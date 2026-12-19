from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_task_contract import (  # noqa: E402
    host_target_task_id,
    is_retired_execution_task,
    phase_lease_counts,
    phase_lease_counts_key,
    phase_usage_totals,
    target_task_phase,
)
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeTaskCreateRequest,
    AgentRuntimeTaskUpdateRequest,
    AgentRuntimeWorkerReportRequest,
)


def test_target_task_uses_only_native_target_buckets() -> None:
    task = {
        "metadata": {
            "target_agent_task": True,
            "target_phase": "validate",
            "target_phase_model_call_count": {"validate": 6},
            "target_phase_lease_counts": {"validate": 5},
        }
    }

    assert target_task_phase(task) == "validate"
    assert phase_usage_totals(task, "model_call_count") == {"validate": 6}
    assert phase_lease_counts(task) == {"validate": 5}
    assert phase_lease_counts_key(task) == "target_phase_lease_counts"


def test_retired_task_metadata_cannot_contribute_budget_or_phase() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l3_safe_validation",
            "host_stage_node_model_call_count": {"l3_safe_validation": 7},
            "host_stage_node_lease_counts": {"l3_safe_validation": 2},
        }
    }

    assert target_task_phase(task) == ""
    assert phase_usage_totals(task, "model_call_count") == {}
    assert phase_lease_counts(task) == {}
    assert phase_lease_counts_key(task) == "target_phase_lease_counts"


def test_target_task_identity_is_shared_across_runtime_layers() -> None:
    assert (
        host_target_task_id("eng-1", "host-1")
        == "host_target.eng-1.host-1.run_agent"
    )


def test_retired_host_stage_metadata_cannot_be_written_through_runtime_apis() -> None:
    create = {
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "title": "retired task",
        "objective": "must be rejected",
        "metadata": {"host_stage_node": "l3_safe_validation"},
    }
    with pytest.raises(ValidationError, match="retired Host-stage metadata"):
        AgentRuntimeTaskCreateRequest(**create)
    with pytest.raises(ValidationError, match="retired Host-stage metadata"):
        AgentRuntimeTaskUpdateRequest(metadata={"host_stage_run_agent": True})
    with pytest.raises(ValidationError, match="retired Host-stage metadata"):
        AgentRuntimeWorkerReportRequest(
            summary="must be rejected",
            metadata={"source": "host_stage_langgraph_materializer"},
        )


def test_stale_retired_rows_are_quarantined_at_the_claim_boundary() -> None:
    assert is_retired_execution_task(
        {"task_id": "host_stage.eng.run_agent", "metadata": {}}
    )
    assert is_retired_execution_task(
        {"task_id": "x", "metadata": {"host_stage_node": "l3_safe_validation"}}
    )
    assert not is_retired_execution_task(
        {
            "task_id": "host_target.eng.host.run_agent",
            "metadata": {"target_agent_task": True, "host_target_loop": True},
        }
    )
