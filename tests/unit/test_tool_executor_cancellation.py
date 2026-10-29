from __future__ import annotations

import sys
import json
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import agent.core.executor as executor_module  # noqa: E402
from agent.core.executor import ToolExecutor  # noqa: E402
from agent.core.models import Decision, PolicyDecision, ToolCall, ToolSpec  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402


class CancelAfter:
    def __init__(self, delay_seconds: float) -> None:
        self.deadline = time.monotonic() + delay_seconds

    @property
    def cancelled(self) -> bool:
        return time.monotonic() >= self.deadline

    @property
    def reason(self) -> str:
        return "operator_cancelled_during_native_tool"


def test_native_tool_executor_terminates_process_on_cancellation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    python_name = Path(sys.executable).name
    tool = ToolSpec(
        id="sleep_test",
        binary=python_name,
        category="test",
        phases=("validation",),
        risk_level="low",
        timeout_seconds=5,
        policy={
            "command_template": [
                sys.executable,
                "-c",
                "import time; time.sleep(5)",
            ]
        },
    )
    monkeypatch.setattr(executor_module, "resolve_binary_path", lambda _value: sys.executable)
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {}, reason="test cancellation"),
        ),
    )

    assert output.status == "cancelled"
    assert "operator_cancelled_during_native_tool" in output.stderr
    assert time.monotonic() - started < 3


def test_poc_sandbox_executor_terminates_process_on_cancellation(
    tmp_path: Path,
) -> None:
    tool = ToolSpec(
        id="poc_sandbox_run",
        binary="internal",
        category="poc_validation",
        phases=("validation",),
        risk_level="medium",
        timeout_seconds=5,
    )
    executor = ToolExecutor(
        EvidenceStore(tmp_path),
        dry_run=False,
        cancellation=CancelAfter(0.15),
    )
    started = time.monotonic()

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {"name": "sleep", "script": "import time; time.sleep(5)"},
                reason="test sandbox cancellation",
            ),
        ),
    )

    assert output.status == "cancelled"
    payload = json.loads(output.stdout)
    assert payload["status"] == "cancelled"
    assert "operator_cancelled_during_native_tool" in payload["stderr_preview"]
    assert time.monotonic() - started < 3
