from __future__ import annotations

import json
import tempfile
import threading
import time
from concurrent.futures import Future
from datetime import datetime, timezone
from types import SimpleNamespace

from netsec_control_plane.agent_runtime import (
    AgentRuntimeTaskClaimRequest,
    claimable_task_from_snapshot,
)
from netsec_control_plane.agent_worker_daemon import (
    AgentWorkerDaemon,
    AgentWorkerDaemonConfig,
    _engagement_row_needs_polling,
    _is_closure_task,
    _is_real_ready_task,
    _prioritize_explicit_recovery_rows,
    _row_structurally_finished,
)


class _RecordingClient:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, object]]] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posts.append((path, payload))
        return {"task": {"task_id": "retry-1"}, "event": {}, "snapshot": {}}


def test_engagement_in_flight_worker_is_detected_for_runs_and_lanes() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    run_future = Future()
    lane_future = Future()

    daemon._run_futures[("eng-live", "host-run")] = run_future
    assert daemon._engagement_has_in_flight_worker("eng-live") is True

    run_future.set_result(None)
    assert daemon._engagement_has_in_flight_worker("eng-live") is False

    daemon._engagement_futures["eng-live"] = {lane_future}
    assert daemon._engagement_has_in_flight_worker("eng-live") is True

    lane_future.set_result(None)
    assert daemon._engagement_has_in_flight_worker("eng-live") is False


def test_explicit_run_agent_recovery_is_closure_work() -> None:
    task = {
        "task_id": "run-agent",
        "status": "ready",
        "worker_kind": "host_pentest",
        "metadata": {
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
        },
    }

    assert _is_closure_task(task) is False
    task["metadata"]["node_budget_recovery"] = True
    assert _is_closure_task(task) is True
    task["metadata"]["node_budget_recovery"] = "judge_proof_candidate_context"
    assert _is_closure_task(task) is False


def test_operator_review_project_polls_only_for_explicit_recovery() -> None:
    row = {
        "current_phase": "host_run_review",
        "metrics": {"running_host_run_count": 0},
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is False
    row["metrics"]["explicit_node_recovery"] = True
    assert _engagement_row_needs_polling(row) is True


def test_exhausted_contract_repair_is_not_real_ready_work() -> None:
    task = {
        "task_id": "task.repair",
        "status": "ready",
        "metadata": {"contract_retries_exhausted": True},
    }

    assert _is_real_ready_task(task) is False
    task["metadata"]["contract_retries_exhausted"] = False
    assert _is_real_ready_task(task) is True


def test_open_mode_stage1_summary_with_handoff_is_pollable() -> None:
    row = {
        "current_phase": "stage1_summary",
        "ready_for_handoff": True,
        "scope_snapshot": SimpleNamespace(risk_mode="open_mode"),
        "metrics": {"running_host_run_count": 0},
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is True

    row["scope_snapshot"] = SimpleNamespace(risk_mode="manual_review")
    assert _engagement_row_needs_polling(row) is False


def test_old_waiting_global_graph_does_not_consume_daemon_demand() -> None:
    row = {
        "current_phase": "web_surface_assessment",
        "created_at": "2026-09-21T16:00:55.400584+08:00",
        "metrics": {
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "latest_graph_run_status": "waiting_worker",
            "latest_graph_run_at": "2026-09-21T16:00:55.400584+08:00",
        },
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is False

    row["created_at"] = datetime.now(timezone.utc).isoformat()
    assert _engagement_row_needs_polling(row) is True


def test_fresh_asset_discovery_waiting_for_worker_is_pollable() -> None:
    row = {
        "current_phase": "asset_discovery",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "latest_graph_run_status": "waiting_worker",
        },
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is True

    row["created_at"] = "2026-09-21T16:00:55.400584+08:00"
    assert _engagement_row_needs_polling(row) is False


def test_cancelled_project_is_never_polled_even_for_explicit_recovery() -> None:
    row = {
        "current_phase": "cancelled",
        "metrics": {
            "running_host_run_count": 1,
            "explicit_node_recovery": True,
        },
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is False


def test_terminal_host_run_with_active_pool_polls_once_to_settle() -> None:
    row = {
        "current_phase": "host_run_review",
        "metrics": {
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "cancelled_host_run_count": 1,
            "explicit_node_recovery": True,
        },
        "worker_pool": {"enabled": True, "paused": False},
    }

    assert _engagement_row_needs_polling(row) is True

    row["worker_pool"] = {"enabled": False, "paused": False}
    assert _engagement_row_needs_polling(row) is False


def test_terminal_host_run_rows_are_not_claimable() -> None:
    task = SimpleNamespace(
        task_id="task.host.leftover",
        session_id="session-1",
        status="ready",
        priority=50,
        created_at=datetime.now(timezone.utc),
        blockers=(),
        metadata={},
        depends_on_task_ids=(),
        lease=None,
        host_run_id="host-run-terminal",
    )
    snapshot = SimpleNamespace(
        sessions=(),
        archived_session_ids=(),
        tasks=(task,),
    )
    request = AgentRuntimeTaskClaimRequest(holder_id="worker-a")

    claimed, skipped, reason = claimable_task_from_snapshot(
        snapshot,
        request,
        terminal_host_run_ids={"host-run-terminal"},
    )

    assert claimed is None
    assert skipped == ("task.host.leftover",)
    assert reason == "no ready runtime task matched the claim criteria"


def test_terminal_explicit_recovery_does_not_keep_engagement_open() -> None:
    row = {
        "current_phase": "host_run_review",
        "metrics": {
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "completed_host_run_count": 1,
            "latest_graph_run_status": "completed",
            "explicit_node_recovery": True,
        },
    }

    assert _row_structurally_finished(row) is True


def test_terminal_host_runs_finish_the_engagement_even_if_projection_phase_lags() -> None:
    row = {
        "current_phase": "web_attack_channel_review",
        "metrics": {
            "host_run_count": 2,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "completed_host_run_count": 1,
            "failed_host_run_count": 1,
            "cancelled_host_run_count": 0,
            "explicit_node_recovery": False,
        },
    }

    assert _row_structurally_finished(row) is True


def test_budget_exhausted_host_run_is_terminal_not_idle_running_work() -> None:
    row = {
        "current_phase": "host_run_review",
        "metrics": {
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "completed_host_run_count": 0,
            "budget_exhausted_host_run_count": 1,
            "failed_host_run_count": 0,
            "cancelled_host_run_count": 0,
            "terminal_host_run_count": 1,
        },
    }

    assert _row_structurally_finished(row) is True


def test_completed_global_graph_does_not_hide_a_prepared_host_run() -> None:
    row = {
        "current_phase": "host_run_review",
        "metrics": {
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 1,
            "completed_host_run_count": 0,
            "failed_host_run_count": 0,
            "cancelled_host_run_count": 0,
            "latest_graph_run_status": "completed",
            "explicit_node_recovery": True,
        },
    }

    assert _row_structurally_finished(row) is False


def test_nonterminal_host_run_does_not_borrow_global_graph_completion() -> None:
    row = {
        "current_phase": "host_pentest_running",
        "metrics": {
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "completed_host_run_count": 0,
            "failed_host_run_count": 0,
            "cancelled_host_run_count": 0,
            "latest_graph_run_status": "completed",
        },
    }

    assert _row_structurally_finished(row) is False


def test_explicit_recovery_rows_preempt_maintenance_rows() -> None:
    maintenance = {
        "engagement_id": "eng-old",
        "metrics": {"running_host_run_count": 0},
    }
    recovery = {
        "engagement_id": "eng-recovery",
        "metrics": {"explicit_node_recovery": True},
    }

    assert _prioritize_explicit_recovery_rows([maintenance, recovery]) == [recovery, maintenance]
    assert _prioritize_explicit_recovery_rows([maintenance]) == [maintenance]


def test_terminal_explicit_recovery_does_not_starve_active_runs() -> None:
    active = {
        "engagement_id": "eng-active",
        "current_phase": "host_pentest_running",
        "metrics": {"running_host_run_count": 1},
    }
    stale_recovery = {
        "engagement_id": "eng-stale-recovery",
        "current_phase": "host_run_review",
        "metrics": {
            "explicit_node_recovery": True,
            "host_run_count": 1,
            "running_host_run_count": 0,
            "prepared_host_run_count": 0,
            "cancelled_host_run_count": 1,
        },
    }

    assert _prioritize_explicit_recovery_rows([active, stale_recovery]) == [
        active,
        stale_recovery,
    ]


def test_ready_host_run_agent_is_synced_once_before_claim() -> None:
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test")
    )
    posts: list[tuple[str, dict[str, object]]] = []

    class Client:
        @staticmethod
        def post_json(path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {}

    tasks = (
        {
            "task_id": "run-agent",
            "status": "ready",
            "host_run_id": "host-run",
            "metadata": {"host_stage_run_agent": True},
        },
    )

    assert daemon._preclaim_sync_ready_host_run_agents(
        Client(), engagement_id="eng-live", tasks=tasks, sync_client=Client()
    ) is True
    assert daemon._preclaim_sync_ready_host_run_agents(
        Client(), engagement_id="eng-live", tasks=tasks, sync_client=Client()
    ) is None
    assert len(posts) == 1
    assert posts[0][0] == "/engagements/eng-live/host-runs/host-run/agent-framework:sync-run-agent"
    assert posts[0][1] == {
        "actor_id": "embedded_agent_worker",
        "reason": "sync ready Host run agent before first claim after restart",
    }


def test_failed_preclaim_host_sync_reports_unsafe_to_claim() -> None:
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test")
    )

    class FailingClient:
        @staticmethod
        def post_json(path: str, payload: dict[str, object]) -> dict[str, object]:
            raise TimeoutError("graph still running")

    tasks = (
        {
            "task_id": "run-agent",
            "status": "ready",
            "host_run_id": "host-run",
            "metadata": {"host_stage_run_agent": True},
        },
    )
    assert (
        daemon._preclaim_sync_ready_host_run_agents(
            FailingClient(),
            engagement_id="eng-live",
            tasks=tasks,
            sync_client=FailingClient(),
        )
        is False
    )


def test_operator_review_phases_do_not_generate_daemon_demand() -> None:
    assert (
        _engagement_row_needs_polling(
            {
                "current_phase": "stage1_summary",
                "metrics": {"running_host_run_count": 0},
                "worker_pool": {"enabled": True, "paused": False},
            }
        )
        is False
    )
    assert (
        _engagement_row_needs_polling(
            {
                "current_phase": "host_run_review",
                "metrics": {"running_host_run_count": 0},
                "worker_pool": {"enabled": True, "paused": False},
            }
        )
        is False
    )
    assert (
        _engagement_row_needs_polling(
            {
                "current_phase": "stage1_summary",
                "metrics": {"running_host_run_count": 1},
                "worker_pool": {"enabled": True, "paused": False},
            }
        )
        is True
    )
    assert (
        _engagement_row_needs_polling(
            {
                "current_phase": "asset_discovery",
                "metrics": {
                    "running_host_run_count": 0,
                    "latest_graph_run_status": "interrupted",
                },
                "worker_pool": {"enabled": True, "paused": False},
            }
        )
        is False
    )


def test_daemon_does_not_restart_old_asset_discovery_graphs() -> None:
    class _NoPostClient:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            raise AssertionError((path, payload))

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )

    daemon._kick_off_unstarted_pool_graph(
        _NoPostClient(),
        engagement_id="eng-old-asset-discovery",
        rows=(),
        phase="asset_discovery",
        latest_graph_run_status="interrupted",
    )
    daemon._kick_off_unstarted_pool_graph(
        _NoPostClient(),
        engagement_id="eng-old-web-surface",
        rows=(),
        phase="web_surface_assessment",
        latest_graph_run_status="waiting_worker",
    )
    assert (
        _engagement_row_needs_polling(
            {
                "current_phase": "host_pentest_running",
                "metrics": {"running_host_run_count": 0},
                "worker_pool": {"enabled": True, "paused": False},
            }
        )
        is True
    )


def test_worker_uses_its_own_long_http_client(monkeypatch) -> None:
    """A model turn must not inherit the daemon poll client's short timeout."""

    import netsec_control_plane.agent_worker_daemon as daemon_module

    captured: dict[str, object] = {}

    def fake_run(config, *, client=None, stop_requested=None):
        captured["config"] = config
        captured["client"] = client
        captured["stop_requested"] = stop_requested
        return {"ok": True}

    monkeypatch.setattr(daemon_module, "run_agent_worker_runner", fake_run)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )

    result = daemon._run_single_worker(
        SimpleNamespace(),
        engagement_id="eng-worker-http-budget",
        runner_index=1,
        max_tasks=1,
        max_parallel=4,
        max_turns=8,
        max_total_turns=48,
        host_run_id=None,
        worker_kinds=(),
        force_single_task=True,
        demo_mode=False,
    )

    assert result == {"ok": True}
    assert captured["client"] is None
    assert captured["config"].http_timeout_seconds == daemon.config.http_timeout_seconds


def test_daemon_watchdog_releases_overdue_run_agent_lease() -> None:
    # 1.3A watchdog: an overdue run agent is dropped from the active futures
    # and its lease is released back to ready so the next poll re-claims it.
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    posts: list[tuple[str, dict[str, object]]] = []

    class _WatchdogClient:
        def get_json(self, path: str) -> dict[str, object]:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {
                    "tasks": [
                        {
                            "task_id": "run-agent-1",
                            "host_run_id": "host-run-1",
                            "status": "running",
                            "metadata": {"host_stage_run_agent": True},
                            "lease": {"lease_id": "lease-1", "status": "active"},
                        }
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {"task": {"task_id": "run-agent-1"}, "event": {}, "snapshot": {}}

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    daemon._release_overdue_run_agent(_WatchdogClient(), engagement_id="eng-watchdog-1", run_id="host-run-1")
    assert len(posts) == 1
    path, payload = posts[0]
    assert path.endswith("/agent-runtime/tasks/run-agent-1:release")
    assert payload["lease_id"] == "lease-1"
    assert payload["status"] == "ready"
    assert payload["metadata"]["watchdog_reclaimed"] is True



def test_daemon_idle_host_advance_recovers_parked_run() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    posts: list[tuple[str, dict[str, object]]] = []

    class _HostIdleClient:
        def get_json(self, path: str) -> dict[str, object]:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {
                    "tasks": [
                        {
                            "task_id": "run-agent-1",
                            "host_run_id": "host-run-1",
                            "status": "completed",
                            "metadata": {"host_stage_run_agent": True, "lease_status": "released"},
                        }
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {"status": "waiting_worker", "metrics": {"executed_node_count": 1}}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    daemon._continue_idle_host_graph(_HostIdleClient(), engagement_id="eng-parked-1")
    assert len(posts) == 1
    path, payload = posts[0]
    assert path.endswith("/host-runs/host-run-1/agent-framework:run")
    assert payload["start_node"] == "auto"
    assert payload["include_terminal_nodes"] is True


def test_daemon_idle_host_advance_skips_active_run() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    class _ActiveClient:
        def get_json(self, path: str) -> dict[str, object]:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {
                    "tasks": [
                        {
                            "task_id": "run-agent-1",
                            "host_run_id": "host-run-1",
                            "status": "completed",
                            "metadata": {"host_stage_run_agent": True},
                        },
                        {
                            "task_id": "run-agent-1-next",
                            "host_run_id": "host-run-1",
                            "status": "ready",
                            "metadata": {"host_stage_run_agent": True, "host_stage_node": "web_access_validation"},
                        },
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            raise AssertionError("must not advance while a successor is ready")

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    daemon._continue_idle_host_graph(_ActiveClient(), engagement_id="eng-active-1")


def test_daemon_idle_host_advance_never_replays_terminal_run() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    class _TerminalClient:
        def get_json(self, path: str) -> dict[str, object]:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {
                    "tasks": [
                        {
                            "task_id": "run-agent-1",
                            "host_run_id": "host-run-cancelled",
                            "status": "completed",
                            "metadata": {"host_stage_run_agent": True},
                        }
                    ]
                }
            if path.endswith("/host-runs"):
                return {
                    "host_runs": [
                        {
                            "run_id": "host-run-cancelled",
                            "status": "cancelled",
                        }
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            raise AssertionError(
                "a terminal Host run must never be replayed by idle recovery"
            )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )
    daemon._continue_idle_host_graph(
        _TerminalClient(),
        engagement_id="eng-terminal-1",
    )

    assert "host-run-cancelled" in daemon._host_run_terminal_latched


def test_daemon_auto_retries_repairable_deferred_task() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=[
            {
                "task_id": "task.l2",
                "status": "deferred",
                "attempt": 1,
                "blockers": ("host_l2_hypothesis_refs_missing",),
                "metadata": {"repair_actions": ("emit_structured_hypothesis_refs",), "failure_category": "knowledge_skill"},
            }
        ],
    )
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime/tasks/task.l2:retry")
    assert payload["branch_mode"] == "retry"
    assert payload["status"] == "ready"
    assert payload["metadata"]["automatic_retry"] is True


def test_daemon_never_retries_a_projection_only_row() -> None:
    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-projection",
        tasks=[
            {
                "task_id": "derived.supervisor.root.eng-projection",
                "status": "failed",
                "attempt": 1,
                "metadata": {
                    "source": "derived_projection",
                    "execution_owner": "projection_only",
                },
            }
        ],
    )

    assert client.posts == []


def test_daemon_does_not_branch_a_persistent_host_run_agent() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-host",
        tasks=[
            {
                "task_id": "host_stage.eng-1.host-1.run_agent",
                "status": "deferred",
                "attempt": 1,
                "host_run_id": "host-1",
                "blockers": ("host_evidence_needs_evidence",),
                "metadata": {
                    "host_stage_run_agent": True,
                    "host_stage_node": "host_evidence_judge",
                    "repair_actions": ("bind_claim_to_target_bound_evidence_ref",),
                },
            }
        ],
    )

    assert client.posts == []


def test_report_semantic_coverage_block_does_not_spawn_a_retry_storm() -> None:
    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-report",
        tasks=[
            {
                "task_id": "task.report.writer.eng-report",
                "status": "deferred",
                "attempt": 1,
                "worker_kind": "report_writer",
                "blockers": ("coverage_empty",),
                "metadata": {
                    "failure_category": "coverage_empty",
                    "retryable": False,
                },
            }
        ],
    )

    assert client.posts == []


def test_daemon_does_not_branch_a_projected_host_node_task() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-host",
        tasks=[
            {
                "task_id": "host_stage.eng-1.host-1.web_access_validation",
                "status": "deferred",
                "attempt": 1,
                "host_run_id": "host-1",
                "blockers": ("authenticated_surface_not_enumerated",),
                "metadata": {
                    "host_stage_node": "web_access_validation",
                    "repair_actions": ("enumerate_authenticated_surface",),
                },
            }
        ],
    )

    assert client.posts == []


def test_daemon_does_not_branch_a_persistent_service_handler_task() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-stage1",
        tasks=[
            {
                "task_id": "operator.web_asset_intelligence.web_surface.agent",
                "status": "deferred",
                "attempt": 1,
                "blockers": ("web_surface_contract_missing",),
                "metadata": {
                    "source": "agent_framework_service_handler",
                    "repair_actions": ("emit_structured_surface_contract",),
                },
            }
        ],
    )

    assert client.posts == []


def test_paused_pool_reaps_dead_worker_leases_without_claiming() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    client = _RecordingClient()
    result = daemon._run_engagement_workers(
        client,
        engagement_id="eng-paused",
        global_running_host_runs=0,
        own_running_host_runs=0,
        structurally_finished=False,
        uncached_llm_tokens=0,
        estimated_cost_usd=0.0,
        tool_call_count=0,
        pool_policy={"enabled": True, "paused": True},
        current_phase="host_pentest_running",
    )

    assert result == ([], ())
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime:reap-expired-leases")
    assert payload["task_ids"] == []


def test_daemon_skips_operator_gate_and_attempt_limit() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=[
            {
                "task_id": "task.gate",
                "status": "deferred",
                "attempt": 1,
                "blockers": ("mode_change_request_pending",),
                "metadata": {"repair_actions": ("review_mode_change",)},
            },
            {
                "task_id": "task.exhausted",
                "status": "failed",
                "attempt": 4,
                "blockers": ("retryable",),
                "metadata": {"repair_actions": ("retry_agent_worker_task",)},
            },
            {
                "task_id": "task.gave_up",
                "status": "failed",
                "attempt": 1,
                "blockers": ("defer_without_repair_actions",),
                "metadata": {
                    "repair_actions": (),
                    "failure_category": "gave_up_without_plan",
                },
            },
        ],
    )
    assert client.posts == []


def test_daemon_promotes_worker_stopped_deferral_to_ready() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=[
            {
                "task_id": "task.stopped",
                "status": "deferred",
                "attempt": 4,
                "blockers": ("worker_stopped",),
                "metadata": {"interrupt_reason": "worker_stopped"},
            }
        ],
    )
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime/tasks/task.stopped:update")
    assert payload["status"] == "ready"
    assert payload["metadata"]["worker_stopped_promoted_to_ready"] is True


def test_daemon_promotes_worker_stopped_deferral_from_tuple() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=(
            {
                "task_id": "task.stopped",
                "status": "deferred",
                "attempt": 4,
                "blockers": ("worker_stopped",),
                "metadata": {"interrupt_reason": "worker_stopped"},
            },
        ),
    )
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime/tasks/task.stopped:update")
    assert payload["status"] == "ready"


def test_daemon_finalizes_deferred_chain_when_attempt_cap_reached() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=[
            {
                "task_id": "task.source",
                "status": "deferred",
                "attempt": 3,
                "blockers": (),
                "metadata": {"repair_actions": ("retry_agent_worker_task",)},
            },
            {
                "task_id": "task.leaf",
                "status": "deferred",
                "attempt": 4,
                "source_task_id": "task.source",
                "blockers": (),
                "metadata": {},
            },
        ],
    )
    # The chain reached the retry cap: the daemon must terminate the parked
    # source instead of spawning an unbounded sequence of attempt-4 retries.
    assert len(client.posts) == 2
    paths = {path for path, _ in client.posts}
    assert all(path.endswith(":update") for path in paths)
    for _, payload in client.posts:
        assert payload["status"] == "failed"
        assert "automatic_retries_exhausted" in payload["blockers"]


def test_daemon_stops_retrying_after_a_successor_completed_at_cap() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://127.0.0.1:8000",
        )
    )
    client = _RecordingClient()
    daemon._auto_retry_repairable_tasks(
        client,
        engagement_id="eng-lab",
        tasks=[
            {
                "task_id": "task.source",
                "status": "deferred",
                "attempt": 3,
                "blockers": (),
                "metadata": {"repair_actions": ("retry_agent_worker_task",)},
            },
            {
                "task_id": "task.leaf",
                "status": "completed",
                "attempt": 4,
                "source_task_id": "task.source",
                "blockers": (),
                "metadata": {},
            },
        ],
    )
    # A completed attempt-4 successor means the chain already resolved; the
    # daemon must not create another retry, and the parked source is finalized.
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime/tasks/task.source:update")
    assert payload["status"] == "failed"


def test_contract_retry_plan_applies_to_structured_output_failures() -> None:
    from netsec_control_plane.agent_worker_runner import (
        MAX_CONTRACT_AUTO_RETRIES,
        _contract_retry_plan,
    )

    plan = _contract_retry_plan(
        {
            "status": "deferred",
            "summary": "Host L2 final response did not include hypothesis_refs or work_order_refs.",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("host_l2_hypothesis_refs_missing",),
            },
            "repair_actions": ("emit_structured_hypothesis_refs",),
        },
        {},
        envelope={
            "node_id": "l2_hypothesis_generation",
            "response_language": "en-US",
            "node_phase": "l2_hypothesis_generation",
        },
        turn_index=3,
        config=type(
            "Cfg",
            (),
            {"max_total_turns_per_task": 120},
        )(),
    )
    assert plan is not None
    assert plan["retry"] is True
    assert plan["attempt"] == 1
    assert "host_l2_hypothesis_refs_missing" in plan["missing_contract_hint"]
    assert plan["attempt"] <= MAX_CONTRACT_AUTO_RETRIES


def test_contract_retry_evidence_missing_allows_tools_but_shape_failure_stays_repair_only() -> None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()

    evidence_missing = _contract_retry_plan(
        {
            "status": "deferred",
            "summary": "web verdicts missing",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("channel_verdicts_missing",),
            },
            "repair_actions": ("emit_channel_verdicts",),
        },
        {},
        envelope={"node_id": "web_access_validation", "response_language": "en-US", "node_phase": "web_access_validation"},
        turn_index=3,
        config=cfg,
    )
    assert evidence_missing is not None
    assert evidence_missing["repair_only"] is False
    assert "channel_verdicts_missing" in evidence_missing["missing_contract_hint"]


def test_contract_retry_caps_coverage_fanout_to_one_retry() -> None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    fanout = _contract_retry_plan(
        {
            "status": "deferred",
            "summary": "channel verdict missing",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("channel_verdicts_missing",),
            },
            "repair_actions": ("emit_channel_verdicts",),
        },
        {"source": "coverage_fanout", "contract_failure_count": 1},
        envelope={"node_id": "command_primitive_verification", "response_language": "en-US", "node_phase": "command_primitive_verification"},
        turn_index=3,
        config=cfg,
    )
    assert fanout is None

    spawned_fanout = _contract_retry_plan(
        {
            "status": "deferred",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("channel_verdicts_missing",),
            },
        },
        {"spawn_reason": "coverage_fanout", "contract_failure_count": 1},
        envelope={"node_id": "l3_safe_validation", "response_language": "en-US"},
        turn_index=3,
        config=cfg,
    )
    assert spawned_fanout is None

    shape_failure = _contract_retry_plan(
        {
            "status": "deferred",
            "summary": "json shape invalid",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("json_object_shape_invalid",),
            },
            "repair_actions": ("emit_compact_json_object",),
        },
        {},
        envelope={"node_id": "web_access_validation", "response_language": "en-US", "node_phase": "web_access_validation"},
        turn_index=3,
        config=cfg,
    )
    assert shape_failure is not None
    assert shape_failure["repair_only"] is True


def test_safe_validation_retry_without_evidence_can_run_tools() -> None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    no_evidence = _contract_retry_plan(
        {
            "status": "deferred",
            "failure_attribution": {"category": "no_progress", "blockers": ()},
        },
        {},
        envelope={
            "node_id": "safe_validation",
            "worker_kind": "safe_validation",
            "response_language": "en-US",
        },
        turn_index=6,
        config=cfg,
    )
    assert no_evidence is not None
    assert no_evidence["repair_only"] is False

    shape_failure = _contract_retry_plan(
        {
            "status": "deferred",
            "evidence_ref_ids": ["ev-target-1"],
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("json_object_shape_invalid",),
            },
        },
        {},
        envelope={
            "node_id": "safe_validation",
            "worker_kind": "safe_validation",
            "response_language": "en-US",
        },
        turn_index=2,
        config=cfg,
    )
    assert shape_failure is not None
    assert shape_failure["repair_only"] is True


def test_coverage_fanout_metadata_and_turn_cap_are_bounded() -> None:
    from netsec_control_plane.agent_worker_runner import (
        _coverage_fanout_turn_cap,
        _is_coverage_fanout_task,
    )

    assert _is_coverage_fanout_task({"source": "coverage_fanout"})
    assert _is_coverage_fanout_task({"spawn_reason": "coverage_fanout"})
    assert not _is_coverage_fanout_task({"source": "agent_spawn"})
    assert _coverage_fanout_turn_cap(20) == 6
    assert _coverage_fanout_turn_cap(3) == 3


def test_direct_model_tools_do_not_shadow_builtin_harness_tools() -> None:
    from collections import Counter

    from agent.core.tool_registry import ToolRegistry
    from agent.integrations.mcp import native_tool_runtime_model_tools
    from netsec_control_plane.agent_worker_runner import _direct_model_tools

    registry = ToolRegistry.from_file("configs/tool-registry.yaml")
    envelope = {
        "agent_role": "host_pentest",
        "node_phase": "host_context_bootstrap",
        "tool_catalog": {},
        "objective": "bootstrap host stage",
    }
    tools = [
        *native_tool_runtime_model_tools(include_knowledge=True),
        *_direct_model_tools(envelope=envelope, registry=registry, cap=64),
    ]
    names = [str((tool.get("function") or {}).get("name") or "") for tool in tools]
    counts = Counter(names)
    duplicates = {name: count for name, count in counts.items() if count > 1}
    assert not duplicates, f"duplicate tool names sent to provider: {duplicates}"
    assert counts["knowledge_search"] == 1
    assert counts["tool_call"] == 1


def test_dedupe_model_tools_returns_first_winner_and_duplicate_names() -> None:
    from netsec_control_plane.agent_worker_runner import _dedupe_model_tools

    tools = [
        {"function": {"name": "tool_search", "parameters": {}}},
        {"function": {"name": "tool_search", "parameters": {"shadow": True}}},
        {"function": {"name": "resource_read", "parameters": {}}},
    ]
    deduped, duplicates = _dedupe_model_tools(tools)

    assert [tool["function"]["name"] for tool in deduped] == ["tool_search", "resource_read"]
    assert duplicates == ["tool_search"]


def test_model_call_failure_classification_schema_invalid() -> None:
    from netsec_control_plane.agent_worker_runner import _classify_model_call_failure

    exc = RuntimeError(
        'LLM API HTTP 400: {"error":{"message":"Invalid schema for function '
        "'test_identity_read': [\\\"reason\\\",\\\"reason\\\"] has non-unique "
        'elements","type":"invalid_request_error"}}'
    )
    failure = _classify_model_call_failure(exc)
    assert failure["category"] == "tool_schema_invalid"
    assert failure["blocker"] == "tool_schema_invalid"
    assert failure["retryable"] is True
    assert "repair_tool_schema" in failure["repair_actions"]


def test_model_call_failure_classification_transient_and_provider() -> None:
    from netsec_control_plane.agent_worker_runner import _classify_model_call_failure

    transient = _classify_model_call_failure(TimeoutError("connection timed out"))
    assert transient["category"] == "llm_provider_transient_error"
    assert transient["retryable"] is True

    provider = _classify_model_call_failure(RuntimeError("LLM API HTTP 401: unauthorized"))
    assert provider["category"] == "llm_provider_error"
    assert provider["blocker"] == "llm_provider_unavailable"
    assert provider["retryable"] is False

    provider_5xx = _classify_model_call_failure(
        RuntimeError(
            "litellm.InternalServerError: InternalServerError: "
            "DeepseekException - Internal Server Error"
        )
    )
    assert provider_5xx["category"] == "llm_provider_transient_error"
    assert provider_5xx["retryable"] is True
    assert provider_5xx["auto_retry"] is False
    assert transient["auto_retry"] is True


def test_host_provider_5xx_pauses_run_instead_of_failing_it() -> None:
    from netsec_control_plane.agent_worker_runner import _host_target_provider_recovery

    outage = _host_target_provider_recovery(
        "failed",
        "host_target_loop_failed:InternalServerError: Internal Server Error",
        0,
    )
    assert outage["provider_paused"] is True
    assert outage["transient_retry"] is False

    timeout = _host_target_provider_recovery(
        "failed",
        "host_target_loop_failed:TimeoutError: connection timed out",
        0,
    )
    assert timeout["transient_retry"] is True
    assert timeout["provider_paused"] is False

    auth = _host_target_provider_recovery(
        "failed",
        "host_target_loop_failed:RuntimeError: LLM API HTTP 401 unauthorized",
        0,
    )
    assert auth["transient_retry"] is False
    assert auth["provider_paused"] is False


def _runtime_config_path(max_tasks: int, max_parallel: int) -> str:
    handle = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(
        {
            "schema_version": "netsec.agent_runtime_config/1",
            "max_tasks_per_engagement": max_tasks,
            "max_parallel_tasks_per_engagement": max_parallel,
            "max_turns_per_task": 16,
            "max_total_turns_per_task": 120,
            "enable_knowledge_default": True,
        },
        handle,
    )
    handle.close()
    return handle.name


class _FakeControlPlaneClient:
    def get_json(self, path: str) -> dict[str, object]:
        if path == "/model-provider":
            return {"model_provider": {"configured": True}}
        if path in {"/engagements", "/engagements?daemon=1"}:
            return {
                "engagements": [
                    {"engagement_id": "eng-broken"},
                    {"engagement_id": "eng-healthy"},
                ]
            }
        if path.endswith("/agent-runtime/worker-pool"):
            return {"policy": {"enabled": True, "paused": False}}
        if path.endswith("/agent-runtime?lightweight=1"):
            return {"tasks": [{"task_id": "ready-task", "status": "ready"}]}
        if path.endswith("/agent-runtime"):
            return {"tasks": [{"task_id": "ready-task", "status": "ready"}]}
        raise AssertionError(path)

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        raise AssertionError((path, payload))


def test_projection_daemon_polls_without_execution_side_effects() -> None:
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            execution_mode="projection",
        )
    )
    reads: list[str] = []

    class ProjectionClient:
        def get_json(self, path: str) -> dict[str, object]:
            reads.append(path)
            if path == "/engagements?daemon=1":
                return {
                    "engagements": [
                        {
                            "engagement_id": "eng-projection",
                            "current_phase": "host_pentest_running",
                            "metrics": {"running_host_run_count": 1},
                        }
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            raise AssertionError((path, payload))

    daemon._poll_once(ProjectionClient())

    assert reads == ["/engagements?daemon=1"]
    assert daemon._pool is None
    state = daemon.snapshot()
    assert state["execution_mode"] == "projection"
    assert state["status"] == "running"
    assert state["engagement_count"] == 1
    assert state["claimed_task_ids"] == ()
    assert state["has_ready"] is False


def test_embedded_worker_does_not_continue_a_retired_host_stage_graph() -> None:
    config_path = _runtime_config_path(1, 1)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            agent_runtime_config_path=config_path,
        )
    )
    assert daemon.config.max_tasks_per_engagement == 1
    # Default parallel slots are 4 (product default); the explicit runtime
    # config file below overrides the effective snapshot back to 1.
    assert daemon.config.max_parallel_tasks_per_engagement == 4
    assert daemon.snapshot()["max_parallel_tasks_per_engagement"] == 1

    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "host-task",
                        "host_run_id": "host-run",
                        "status": "completed",
                        "metadata": {"host_stage_node": "host_context_bootstrap"},
                    }
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-host",
        tasks=(SimpleNamespace(task_id="host-task", host_run_id="host-run", mission_id="", conversation_id="", graph_run_id=""),),
    )

    assert calls == []


def test_embedded_worker_continues_the_global_graph_but_not_a_retired_host_graph() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "host-terminal-task",
                        "host_run_id": "host-run",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "decide",
                        },
                    }
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            if path.endswith("/agent-framework:run"):
                return {"status": "completed"}
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-host",
        tasks=(SimpleNamespace(task_id="host-terminal-task", host_run_id="host-run"),),
    )

    assert len(calls) == 1
    assert calls[0][0].endswith("/agent-framework/graph:run")


def test_retired_host_graph_continuation_makes_no_http_call() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object], int, int]] = []

    class _BudgetedClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "host-task",
                        "host_run_id": "host-run",
                        "status": "completed",
                        "metadata": {"host_stage_node": "host_context_bootstrap"},
                    }
                ]
            }

        def post_json_with_budget(
            self,
            path: str,
            payload: dict[str, object],
            *,
            timeout_seconds: int,
            max_retries: int,
        ) -> dict[str, object]:
            calls.append((path, payload, timeout_seconds, max_retries))
            return {"status": "waiting_worker", "metrics": {"executed_node_count": 1}}

    daemon._continue_authoritative_graphs(
        _BudgetedClient(),
        engagement_id="eng-host-budget",
        tasks=(SimpleNamespace(task_id="host-task", host_run_id="host-run"),),
    )

    assert calls == []


def test_host_graph_continuation_timeout_does_not_abort_engagement_poll() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))

    class _TimeoutClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "host-task",
                        "host_run_id": "host-run",
                        "status": "completed",
                        "metadata": {"host_stage_node": "host_context_bootstrap"},
                    }
                ]
            }

        def post_json_with_budget(
            self,
            path: str,
            payload: dict[str, object],
            *,
            timeout_seconds: int,
            max_retries: int,
        ) -> dict[str, object]:
            raise TimeoutError("host graph still running")

    daemon._continue_authoritative_graphs(
        _TimeoutClient(),
        engagement_id="eng-host-timeout",
        tasks=(SimpleNamespace(task_id="host-task", host_run_id="host-run"),),
    )


def test_embedded_worker_parks_global_graph_while_global_task_is_deferred() -> None:
    """G25: a deferred global task must keep the authoritative graph parked."""

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[str] = []

    class _Client:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "stage1-web-deferred",
                        "host_run_id": "",
                        "status": "deferred",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_surface_assessment",
                        },
                    }
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append(path)
            return {}

    daemon._continue_authoritative_graphs(
        _Client(),
        engagement_id="eng-deferred",
        tasks=(
            SimpleNamespace(
                task_id="stage1-web-deferred",
                host_run_id="",
                mission_id="",
                conversation_id="",
                graph_run_id="",
            ),
        ),
    )
    assert calls == []


def test_embedded_worker_continues_one_canonical_global_graph_without_child_lineage() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "stage1-web",
                        "host_run_id": "",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_surface_assessment",
                        },
                    },
                    {
                        "task_id": "stage1-knowledge",
                        "host_run_id": "",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_surface_assessment",
                        },
                    },
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-stage1",
        tasks=(
            SimpleNamespace(
                task_id="stage1-web",
                host_run_id="",
                mission_id="mission-stage1",
                conversation_id="conversation-web-worker",
                graph_run_id="graph-web-worker",
            ),
            SimpleNamespace(
                task_id="stage1-knowledge",
                host_run_id="",
                mission_id="mission-stage1",
                conversation_id="conversation-knowledge-worker",
                graph_run_id="graph-knowledge-worker",
            ),
        ),
    )

    assert len(calls) == 1
    path, payload = calls[0]
    assert path.endswith("/agent-framework/graph:run")
    assert payload["handler_mode"] == "production_plan"
    assert "mission_id" not in payload
    assert "conversation_id" not in payload
    assert "graph_run_id" not in payload


def test_embedded_worker_waits_for_the_whole_global_generation_before_continuing_graph() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "completed-task",
                        "host_run_id": "",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_asset_discovery",
                        },
                    },
                    {
                        "task_id": "pending-task",
                        "host_run_id": "",
                        "status": "ready",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_surface_assessment",
                        },
                    },
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-stage1",
        tasks=(SimpleNamespace(task_id="completed-task", host_run_id=""),),
    )

    assert calls == []


def test_embedded_worker_continues_graph_when_generation_ends_with_failure() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "completed-task",
                        "host_run_id": "",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_asset_discovery",
                        },
                    },
                    {
                        "task_id": "failed-task",
                        "host_run_id": "",
                        "status": "failed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "web_asset_discovery",
                        },
                    },
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-stage1-failed",
        tasks=(SimpleNamespace(task_id="failed-task", host_run_id=""),),
    )

    assert len(calls) == 1
    assert calls[0][0].endswith("/agent-framework/graph:run")


def test_global_graph_task_bound_to_host_run_does_not_advance_host_subgraph() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime")
            return {
                "tasks": [
                    {
                        "task_id": "judge-task",
                        "host_run_id": "host-run",
                        "status": "completed",
                        "metadata": {
                            "source": "agent_framework_service_handler",
                            "graph_node_id": "evidence_judge",
                        },
                    }
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-stage2",
        tasks=(SimpleNamespace(task_id="judge-task", host_run_id="host-run"),),
    )

    assert len(calls) == 1
    assert calls[0][0].endswith("/agent-framework/graph:run")




def test_idle_engagement_interval_escalates_and_caps() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    first = daemon._escalated_idle_interval("eng-idle-1")
    second = daemon._escalated_idle_interval("eng-idle-1")
    third = daemon._escalated_idle_interval("eng-idle-1")
    assert first == 60.0
    assert second == 120.0
    assert third == 180.0
    assert daemon._idle_streak["eng-idle-1"] == 3
    assert daemon._ENGAGEMENT_IDLE_POLL_INTERVAL == 60.0


def test_active_host_run_bypasses_a_stale_idle_interval(monkeypatch) -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            poll_interval_seconds=3.0,
        )
    )
    engagement_id = "eng-host-resumed"
    daemon._engagement_poll_interval[engagement_id] = 300.0
    daemon._engagement_last_poll_at[engagement_id] = time.monotonic()
    daemon._finished_engagements[engagement_id] = time.monotonic()
    polled: list[str] = []

    class Client:
        def get_json(self, path: str) -> dict[str, object]:
            if path == "/model-provider":
                return {"model_provider": {"configured": True}}
            if path == "/engagements?daemon=1":
                return {
                    "engagements": [
                        {
                            "engagement_id": engagement_id,
                            "current_phase": "host_pentest_running",
                            "metrics": {"running_host_run_count": 1},
                        }
                    ]
                }
            raise AssertionError(path)

    def fake_process(*_args, **_kwargs):
        polled.append(engagement_id)
        return {"claimed_ids": [], "errors": [], "success": 1, "has_ready": True}

    monkeypatch.setattr(daemon, "_process_engagement_once", fake_process)

    daemon._poll_once(Client())

    assert polled == [engagement_id]
    assert engagement_id not in daemon._finished_engagements
    assert daemon._engagement_poll_interval[engagement_id] == 3.0


def test_embedded_agent_worker_isolates_engagement_failures(monkeypatch) -> None:
    config_path = _runtime_config_path(1, 1)
    attempted: list[str] = []
    heartbeat_modes: list[bool] = []

    def fake_runner(config, *, client=None, stop_requested=None):
        del client, stop_requested
        attempted.append(config.engagement_id)
        heartbeat_modes.append(config.heartbeat_enabled)
        if config.engagement_id == "eng-broken":
            raise ValueError("malformed stale task")
        return SimpleNamespace(
            claimed_count=0,
            completed_count=0,
            failed_count=0,
            tasks=(SimpleNamespace(task_id=f"task-{config.engagement_id}"),),
        )

    monkeypatch.setattr("netsec_control_plane.agent_worker_daemon.run_agent_worker_runner", fake_runner)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_tasks_per_engagement=1,
            agent_runtime_config_path=config_path,
        )
    )

    daemon._poll_once(_FakeControlPlaneClient())
    deadline = time.monotonic() + 2.0
    while len(attempted) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)
    # The poll-interval guard is per-process wall-clock state; clear it so a
    # direct second poll reaps the completed worker futures deterministically.
    daemon._engagement_last_poll_at.clear()
    daemon._poll_once(_FakeControlPlaneClient())
    deadline = time.monotonic() + 2.0
    while len(attempted) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)

    state = daemon.snapshot()
    assert "eng-broken" in attempted
    assert "eng-healthy" in attempted
    # A poisoned task keeps its lease until expiry and may be re-attempted on
    # a later poll; the isolation guarantee is that one broken engagement
    # never stops the healthy one from being worked.
    assert attempted.count("eng-broken") >= 1
    assert attempted.count("eng-healthy") >= 1
    assert len(heartbeat_modes) >= 2
    assert all(mode is False for mode in heartbeat_modes)
    # A single worker future failure is recorded without degrading the whole
    # daemon: the healthy engagement still runs and the poll keeps going.
    assert state["status"] == "running"
    assert state["engagement_error_count"] == 0
    assert state["last_failed_engagement_id"] == "eng-broken"
    assert "worker future" in state["last_error"]
    assert "malformed stale task" in state["last_error"]
    assert state["last_success_at"]
    # 0.4 observability: the poll records which task ids its workers handled
    # so operators can see what the daemon actually worked on.
    assert "task-eng-healthy" in state["claimed_task_ids"]
    assert "overdue_worker_ids" in state


def test_embedded_worker_parallel_mode_runs_workers_concurrently(monkeypatch) -> None:
    config_path = _runtime_config_path(2, 2)
    threads: list[str] = []

    def fake_runner(config, *, client=None, stop_requested=None):
        del config, client, stop_requested
        threads.append(threading.current_thread().name)
        time.sleep(0.05)
        return SimpleNamespace(claimed_count=0, completed_count=0, failed_count=0, tasks=())

    monkeypatch.setattr("netsec_control_plane.agent_worker_daemon.run_agent_worker_runner", fake_runner)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_parallel_tasks_per_engagement=2,
            agent_runtime_config_path=config_path,
        )
    )

    daemon._poll_once(_FakeControlPlaneClient())
    deadline = time.monotonic() + 2.0
    while len(threads) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)
    daemon._poll_once(_FakeControlPlaneClient())
    deadline = time.monotonic() + 2.0
    while len(threads) < 4 and time.monotonic() < deadline:
        time.sleep(0.02)

    # 2 worker threads x 2 engagements, executed on pool threads (not serial).
    assert len(threads) >= 4
    assert len(set(threads)) >= 2


def test_daemon_idle_global_graph_advance_closes_stalled_generation() -> None:
    """Stage-4 real-lab finding: when the last worker of a generation finishes
    while siblings are still running, the normal advance path (triggered only
    by freshly finished workers) never fires again.  The idle advance must
    close that window and debounce no-op runs.
    """
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    posts: list[tuple[str, dict[str, object]]] = []

    class _Client:
        def __init__(self, statuses: list[str]) -> None:
            self.statuses = statuses

        def get_json(self, path: str) -> dict[str, object]:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {
                    "tasks": [
                        {
                            "task_id": f"task.{index}",
                            "status": status,
                            "metadata": {
                                "source": "agent_framework_service_handler",
                                "graph_node_id": "web_surface_assessment",
                            },
                        }
                        for index, status in enumerate(self.statuses)
                    ]
                }
            raise AssertionError(path)

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {
                "metrics": {"executed_node_count": 0},
                "host_stage_materializations": [],
            }

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    # A worker finished in this process moments ago: the idle advance should fire.
    daemon._last_worker_completion_at["eng-idle-1"] = time.monotonic()
    daemon._continue_idle_global_graph(_Client(["completed", "completed"]), engagement_id="eng-idle-1")
    # An advance that materialises nothing also writes one durable no-progress
    # mark, so the settle can count the chance across restarts.  That is a second
    # POST to the events endpoint; the debounce this test is about applies to the
    # graph run.
    graph_runs = [item for item in posts if item[0].endswith("/agent-framework/graph:run")]
    assert len(graph_runs) == 1
    path, payload = graph_runs[0]
    assert path.endswith("/agent-framework/graph:run")
    assert payload["reason"] == "continue authoritative LangGraph after idle generation close"
    assert [
        item[1]["payload"]["reason"]
        for item in posts
        if item[0].endswith("/events")
    ] == ["advance_materialised_nothing"]
    # No-op result -> cooldown: a second immediate call must not fire again.
    daemon._continue_idle_global_graph(_Client(["completed", "completed"]), engagement_id="eng-idle-1")
    assert len([item for item in posts if item[0].endswith("/agent-framework/graph:run")]) == 1
    # A non-terminal sibling keeps the graph parked (nothing to close yet).
    daemon._last_idle_graph_advance_at = 0.0
    daemon._continue_idle_global_graph(_Client(["completed", "running"]), engagement_id="eng-idle-1")
    assert len([item for item in posts if item[0].endswith("/agent-framework/graph:run")]) == 1


def test_daemon_does_not_advance_failed_only_generation() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )
    posts: list[tuple[str, dict[str, object]]] = []

    class _FailedClient:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {"metrics": {"executed_node_count": 0}}

    tasks = [
        {
            "task_id": "g-1",
            "status": "failed",
            "metadata": {"source": "agent_framework_service_handler", "graph_node_id": "web_surface_assessment"},
        }
    ]
    daemon._continue_idle_global_graph(_FailedClient(), engagement_id="eng-failed", tasks=tasks)
    daemon._continue_idle_global_graph(_FailedClient(), engagement_id="eng-failed", tasks=tasks)
    assert posts == []

def test_daemon_honors_uncached_token_budget() -> None:
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000", max_uncached_tokens_per_engagement=100)
    )
    client = _RecordingClient()
    summaries, tasks = daemon._run_engagement_workers(
        client,
        engagement_id="eng-lab",
        uncached_llm_tokens=100,
    )
    assert summaries == []
    assert tasks == ()


def test_enabled_pool_without_a_graph_generation_starts_one_once() -> None:
    """A pool that was enabled but never started the graph must not stall silently.

    Live finding (2026-09-14): ``operator-intake:commit`` only starts the
    authoritative graph when ``run_initial_discovery`` is true.  A client that
    read that flag literally created an engagement whose only tasks were UI
    projections -- never claimable by design -- so the pool sat enabled with
    nothing running and no error anywhere.
    """

    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    posts: list[tuple[str, dict[str, object]]] = []

    class _KickoffClient:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    projection_rows = [
        {
            "task_id": "task.web.passive.eng-1",
            "status": "ready",
            "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
        }
    ]
    # The poll passes a tuple, not a list: an isinstance(rows, list) guard here
    # once disabled the whole kickoff in production while the list-shaped test
    # still passed.
    daemon._kick_off_unstarted_pool_graph(
        _KickoffClient(), engagement_id="eng-kickoff-1", rows=tuple(projection_rows)
    )
    assert len(posts) == 1
    path, payload = posts[0]
    assert path.endswith("/engagements/eng-kickoff-1/agent-framework/graph:run")
    assert payload["handler_mode"] == "production_plan"
    assert payload["require_langgraph"] is True

    # Debounced: a graph that refuses to start must not spin the poll loop.
    daemon._kick_off_unstarted_pool_graph(
        _KickoffClient(), engagement_id="eng-kickoff-1", rows=tuple(projection_rows)
    )
    assert len(posts) == 1

    # A live generation is never pre-empted.
    daemon._kick_off_unstarted_pool_graph(
        _KickoffClient(),
        engagement_id="eng-kickoff-2",
        rows=[
            {
                "task_id": "t",
                "status": "running",
                "metadata": {"source": "agent_framework_service_handler"},
            }
        ],
    )
    assert len(posts) == 1

    # ...but the derived worker-plan projection's "running" supervisor row is
    # not live work, and must not block the kickoff.
    daemon._kick_off_unstarted_pool_graph(
        _KickoffClient(),
        engagement_id="eng-kickoff-3",
        rows=(
            {
                "task_id": "derived.supervisor.root.eng-kickoff-3",
                "status": "running",
                "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
            },
            {
                "task_id": "task.web.passive.eng-kickoff-3",
                "status": "ready",
                "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
            },
        ),
    )
    assert len(posts) == 2
    assert posts[1][0].endswith("/engagements/eng-kickoff-3/agent-framework/graph:run")


def test_idle_advance_reaches_the_kickoff_when_handed_a_tuple() -> None:
    """Regression: the poll passes tuples, and a list-only guard made the whole
    idle-advance path dead code in production (it printed nothing and returned).
    """

    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    posts: list[tuple[str, dict[str, object]]] = []

    class _Client:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append((path, payload))
            return {}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    # The pool is enabled and unpaused: the state an operator expects to mean
    # "run".
    daemon._last_pool_policy["eng-tuple-1"] = (True, False, time.monotonic())
    daemon._continue_idle_global_graph(
        _Client(),
        engagement_id="eng-tuple-1",
        tasks=(
            {
                "task_id": "task.web.passive.eng-tuple-1",
                "status": "ready",
                "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
            },
        ),
    )
    assert len(posts) == 1
    assert posts[0][0].endswith("/engagements/eng-tuple-1/agent-framework/graph:run")

    # The active-work cadence check reads the same tuple shape.
    assert daemon._engagement_has_active_work(
        "eng-tuple-2",
        (
            {
                "task_id": "t2",
                "status": "ready",
                "metadata": {"source": "agent_framework_service_handler"},
            },
        ),
    ) is True


def test_a_second_kickoff_does_not_stack_on_a_running_advance() -> None:
    """The cadence is a minute and an advance is minutes -- so one advance at a time.

    Measured on ``eng_accept_20260919_dvwa_full_r23``: the same ``graph:run`` took 527s,
    then 638s, then more than 900s, while the daemon's cadence kept firing every minute.
    Every one of the 15 kickoffs timed out; the server finished the work anyway, so the
    run moved while the daemon reported ``degraded``.
    """

    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    posts: list[str] = []
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    projection_rows = [
        {
            "task_id": "task.web.passive.eng-3",
            "status": "ready",
            "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
        }
    ]

    class _ReentrantClient:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            posts.append(path)
            # The poll ticks again *while* this advance is still running.  Clearing the
            # debounce leaves the in-flight guard as the only thing that can stop it.
            daemon._last_pool_kickoff_at.pop("eng-kickoff-3", None)
            daemon._kick_off_unstarted_pool_graph(
                _ReentrantClient(), engagement_id="eng-kickoff-3", rows=tuple(projection_rows)
            )
            return {}

    daemon._kick_off_unstarted_pool_graph(
        _ReentrantClient(), engagement_id="eng-kickoff-3", rows=tuple(projection_rows)
    )

    assert len(posts) == 1, "a running advance must not have a second one stacked on it"
    assert "eng-kickoff-3" not in daemon._pool_kickoff_in_flight, "the guard must clear"


def test_every_driver_of_the_graph_asks_for_the_same_batch_size() -> None:
    """One ledger, one advance at a time, one batch size -- for all three drivers.

    Measured on eng_accept_20260919_dvwa_full_r23: the pool kickoff asked for 8 nodes after
    the first fix, while the completed-task continuation and the idle continuation still
    asked for 24.  Those two are what the run's last generations came from, and 24 nodes of
    in-process handlers at ~40s a model turn is over fifteen minutes -- longer than any
    HTTP timeout the driver is willing to wait for.
    """

    import pathlib
    import re

    source = pathlib.Path(
        "services/api/netsec_control_plane/agent_worker_daemon.py"
    ).read_text(encoding="utf-8")

    literal_sizes = set(re.findall(r'"max_nodes":\s*(\d+)', source))
    assert literal_sizes == {"2"}, (
        "the full-graph advances must use _GRAPH_ADVANCE_MAX_NODES, not a literal: "
        f"found {sorted(literal_sizes)} (2 is the Host subgraph's one-successor step)"
    )
    assert source.count('"max_nodes": _GRAPH_ADVANCE_MAX_NODES') == 3, (
        "three drivers post a full-graph advance (pool kickoff, completed-task "
        "continuation, idle continuation); each has to use the shared batch size"
    )
