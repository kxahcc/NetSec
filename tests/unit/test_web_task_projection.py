from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _bounded_agent_runtime_task_for_web,
)


class _Task:
    def __init__(self, metadata: dict) -> None:
        self.metadata = metadata

    def model_copy(self, *, update: dict) -> SimpleNamespace:
        return SimpleNamespace(metadata=update["metadata"])


def test_web_task_projection_drops_opaque_execution_diagnostics() -> None:
    task = _Task(
        {
            "source": "agent_framework_service_handler",
            "target_phase": "l3_safe_validation",
            "summary": "bounded operator summary",
            "persisted_tool_loop_transcript": [{"content": "x" * 100_000}],
            "agent_execution_envelope": {"objective": "x" * 100_000},
            "production_service_handler": {"audit": "x" * 100_000},
            "input_evidence_records": [{"body": "x" * 100_000}],
        }
    )

    projected = _bounded_agent_runtime_task_for_web(task)

    assert projected.metadata == {
        "source": "agent_framework_service_handler",
        "target_phase": "l3_safe_validation",
        "summary": "bounded operator summary",
    }
