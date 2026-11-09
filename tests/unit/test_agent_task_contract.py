from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_task_contract import (  # noqa: E402
    host_target_task_id,
    is_legacy_host_stage_task,
    phase_lease_counts,
    phase_lease_counts_key,
    phase_usage_totals,
    target_task_phase,
)


def test_target_task_reads_legacy_usage_but_writes_to_target_buckets() -> None:
    task = {
        "metadata": {
            "target_agent_task": True,
            "target_phase": "validate",
            "host_stage_node_model_call_count": {"validate": 4, "observe": 2},
            "target_phase_model_call_count": {"validate": 6},
            "host_stage_node_lease_counts": {"validate": 3},
            "target_phase_lease_counts": {"validate": 5},
        }
    }

    assert target_task_phase(task) == "validate"
    assert phase_usage_totals(task, "model_call_count") == {
        "validate": 6,
        "observe": 2,
    }
    assert phase_lease_counts(task) == {"validate": 5}
    assert phase_lease_counts_key(task) == "target_phase_lease_counts"


def test_legacy_task_keeps_its_historical_buckets() -> None:
    task = {
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "l3_safe_validation",
            "host_stage_node_model_call_count": {"l3_safe_validation": 7},
            "host_stage_node_lease_counts": {"l3_safe_validation": 2},
        }
    }

    assert target_task_phase(task) == "l3_safe_validation"
    assert phase_usage_totals(task, "model_call_count") == {
        "l3_safe_validation": 7
    }
    assert phase_lease_counts(task) == {"l3_safe_validation": 2}
    assert phase_lease_counts_key(task) == "host_stage_node_lease_counts"


def test_target_task_identity_is_shared_across_runtime_layers() -> None:
    assert (
        host_target_task_id("eng-1", "host-1")
        == "host_target.eng-1.host-1.run_agent"
    )


def test_only_historical_host_stage_tasks_are_retired() -> None:
    assert is_legacy_host_stage_task(
        {"task_id": "host_stage.eng.run_agent", "metadata": {}}
    )
    assert is_legacy_host_stage_task(
        {"task_id": "x", "metadata": {"host_stage_run_agent": True}}
    )
    assert not is_legacy_host_stage_task(
        {
            "task_id": "host_target.eng.host.run_agent",
            "metadata": {"target_agent_task": True, "host_target_loop": True},
        }
    )
