from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "",
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/knowledge",
    "services/skills",
    "services/web_intel",
    "services/cli",
):
    value = str(ROOT / relative) if relative else str(ROOT)
    if value not in sys.path:
        sys.path.insert(0, value)

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from tests.unit.g53b_pressure_support import run_g53b_pressure_suite  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def test_multi_project_pressure_suite_preserves_capacity_restart_and_retention(
    tmp_path: Path,
) -> None:
    suite = run_g53b_pressure_suite(tmp_path, iterations=1)
    workload = suite["iterations"][0]

    multi = workload["multi_project"]
    assert multi["projects"] == 3
    assert multi["work_sessions"] == 6
    assert multi["operations"] == 6
    assert multi["successful_operations"] == 6
    assert multi["runs_completed"] == 12
    assert multi["unique_runs"] == 12
    assert multi["duplicate_run_ids"] == 0
    assert multi["peak_active_global"] == 3
    assert multi["active_overcommit_count"] == 0
    assert multi["project_overcommit_count"] == 0
    assert multi["session_overcommit_count"] == 0
    assert multi["admission_blocked_calls"] >= 1
    assert multi["cross_project_link_count"] == 0
    assert multi["cross_session_link_count"] == 0
    assert multi["continuation_predecessor_mismatch_count"] == 0
    assert multi["scheduler_tick_p95_ms"] is not None

    cancel = workload["background_cancel"]
    assert cancel["operations"] == 4
    assert cancel["cancelled_operations"] == 1
    assert cancel["successful_operations"] == 3
    assert cancel["successful_runs"] == 6
    assert cancel["cancelled_operation_status"] == "cancelled"
    assert cancel["cancelled_operation_future_runs"] == 0
    assert cancel["cross_scope_cancellations"] == 0

    restart = workload["restart_takeover"]
    assert restart["terminal_run_history"] == 505
    assert restart["terminal_operation_history"] == 501
    assert restart["orphan_run_recovered_once"] is True
    assert restart["operation_completed"] is True
    assert restart["resume_attempts"] == 1
    assert restart["duplicate_run_ids"] == 0
    assert restart["missed_recoverable_runs"] == 0
    assert restart["starved_active_operations"] == 0
    assert restart["stale_owner_fenced"] is True
    assert restart["restart_takeover_ms"] > 0

    retention = workload["retention_history"]
    assert retention["terminal_run_history"] == 505
    assert retention["reclaimed_files"] == 2
    assert retention["missed_old_terminal_files"] == 0
    assert retention["deleted_active_files"] == 0
    assert retention["event_truth_preserved"] is True
    assert retention["retention_scan_ms"] > 0


def test_production_surface_attaches_shared_admission_to_runtime_manager(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(
        create_app(
            model_config_store=model_store,
            settings=runtime_v3_settings(tmp_path, auth_enabled=False),
        )
    )
    try:
        surface = client.app.state.runtime_v3_product_surface
        assert (
            surface.manager._admission_service
            is surface.product_service.admission_service
        )
        assert surface.manager._operation_coordinator.executor is surface.manager
    finally:
        client.close()
