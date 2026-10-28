"""An advance is not a request to retry, and it is not driven for a stopped pool.

Measured on the second authorized full run (r28, 2026-09-21): one advance of the live
engagement did not finish inside 150s, while the poll client's timeout was 30s with one retry
-- and three call sites per poll posted the same advance.  The control plane kept executing
every abandoned attempt: py-spy caught nine concurrent ``_execute_engagement_agent_graph``
handlers, most of them inside a report rebuild, one holding the GIL in a deepcopy.  The run's
own obligations then stood still for 40 minutes while its budget drained.

Four pins, each of which fails without its fix:

1. the advance carries its own timeout and is not retried;
2. a client without the budget form (the fakes in tests) still works;
3. three failed advances hold that engagement's advance back, and the hold re-arms;
4. a stopped pool does not reach the advance at all, while a driving pool does.
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from netsec_control_plane.agent_worker_daemon import (
    AgentWorkerDaemon,
    AgentWorkerDaemonConfig,
    _ADVANCE_CIRCUIT_COOLDOWN_SECONDS,
    _ADVANCE_FAILURE_STREAK_BEFORE_CIRCUIT,
    _post_graph_run,
)


class _BudgetRecordingClient:
    """A control-plane client with the budget form; records how the advance was issued."""

    def __init__(self, result: dict[str, object] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.budget_kwargs: list[dict[str, object]] = []
        self.result = result or {"status": "completed"}

    def post_json_with_budget(self, path: str, payload: dict[str, object], **kwargs: object):
        self.calls.append((path, payload))
        self.budget_kwargs.append(dict(kwargs))
        return self.result


class _PlainClient:
    """The shape the test fakes have: no budget form."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.calls.append((path, payload))
        return {"status": "completed"}

    def get_json(self, path: str) -> dict[str, object]:
        return {"policy": {"enabled": True, "paused": False}, "tasks": []}


class _SwitchablePoolClient(_PlainClient):
    """A pool whose enabled/paused pair the test changes between calls."""

    def __init__(self, *, enabled: bool, paused: bool) -> None:
        super().__init__()
        self.enabled = enabled
        self.paused = paused

    def get_json(self, path: str) -> dict[str, object]:
        if path.endswith("/worker-pool"):
            return {"policy": {"enabled": self.enabled, "paused": self.paused}}
        if path.endswith("/obligations"):
            return {"summary": {"open_obligation_count": 0}, "obligations": []}
        return {"tasks": [{"task_id": "task.one", "status": "completed"}]}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def test_the_advance_carries_its_own_timeout_and_is_not_retried() -> None:
    daemon = _daemon()
    client = _BudgetRecordingClient()

    _post_graph_run(
        client,
        "/engagements/eng-x/agent-framework/graph:run",
        {"actor_id": "embedded_agent_worker"},
        timeout_seconds=daemon.config.graph_advance_timeout_seconds,
    )

    assert len(client.calls) == 1
    kwargs = client.budget_kwargs[0]
    assert kwargs.get("max_retries") == 0, (
        "a timed-out advance must not be retried: the control plane is still executing it"
    )
    assert kwargs.get("timeout_seconds") == daemon.config.graph_advance_timeout_seconds, (
        "the advance did not get its own ceiling"
    )
    assert float(daemon.config.graph_advance_timeout_seconds) >= 300.0, (
        "the advance ceiling is below the slowest healthy advance measured (527s was the "
        "worst healthy one seen; 300s is the floor this pin accepts)"
    )


def test_a_client_without_the_budget_form_still_works() -> None:
    client = _PlainClient()
    result = _post_graph_run(
        client,
        "/engagements/eng-x/agent-framework/graph:run",
        {"actor_id": "embedded_agent_worker"},
        timeout_seconds=300.0,
    )
    assert len(client.calls) == 1 and result["status"] == "completed"


def test_failed_advances_hold_the_engagement_back_and_the_hold_re_arms() -> None:
    daemon = _daemon()
    engagement = "eng-x"

    for _ in range(_ADVANCE_FAILURE_STREAK_BEFORE_CIRCUIT - 1):
        daemon._note_advance_failure(engagement, TimeoutError("timed out"))
    assert daemon._advance_circuit_is_open(engagement) is False, "one failure must not hold it"

    daemon._note_advance_failure(engagement, TimeoutError("timed out"))
    assert daemon._advance_circuit_is_open(engagement) is True, "the advance was still driven"
    assert _ADVANCE_CIRCUIT_COOLDOWN_SECONDS > 0

    # The hold re-arms by itself: a genuinely slow engagement is picked up again.
    daemon._advance_circuit_until[engagement] = time.monotonic() - 1.0
    assert daemon._advance_circuit_is_open(engagement) is False
    assert engagement not in daemon._advance_failure_streak

    daemon._note_advance_failure(engagement, TimeoutError("timed out"))
    daemon._note_advance_success(engagement)
    assert engagement not in daemon._advance_failure_streak, "a success must clear the streak"


def test_a_stopped_pool_never_reaches_the_advance_and_a_driving_pool_does() -> None:
    """The wiring pair: the same poll, two pool states, opposite outcomes."""

    def _advance_calls(*, enabled: bool, paused: bool) -> list[str]:
        daemon = _daemon()
        client = _SwitchablePoolClient(enabled=enabled, paused=paused)
        calls: list[str] = []
        # Isolate the gate: the watchers between the claim path and the advance need a much
        # richer snapshot than this fake carries, and an exception there would hide the
        # outcome the pin is about.
        daemon._release_progress_stalled_tasks = lambda *a, **k: None
        daemon._watch_unclaimed_ready_tasks = lambda *a, **k: None
        daemon._watch_undrivable_closure_tasks = lambda *a, **k: None
        daemon._dispatch_subagent_fanout = lambda *a, **k: None
        daemon._kick_off_unstarted_pool_graph = lambda *a, **k: None
        daemon._continue_authoritative_graphs = lambda *a, **k: calls.append("authoritative")
        daemon._continue_idle_host_graph = lambda *a, **k: calls.append("host")
        daemon._continue_idle_global_graph = lambda *a, **k: calls.append("global")
        daemon._process_engagement_once(
            client,
            {"engagement_id": "eng-x", "metrics": {}, "current_phase": "host_run_review"},
            global_running_hosts=0,
        )
        return calls

    assert _advance_calls(enabled=False, paused=True) == [], (
        "a stopped pool was still driven"
    )
    assert _advance_calls(enabled=True, paused=True) == [], (
        "a paused pool was still driven"
    )
    assert _advance_calls(enabled=True, paused=False) != [], (
        "the pin would pass even if nothing ever advanced"
    )


def test_graph_kickoff_is_scheduled_without_blocking_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    daemon = _daemon()
    submitted: list[tuple[object, tuple[object, ...], dict[str, object]]] = []

    class ImmediateExecutor:
        def submit(self, function, *args, **kwargs):
            submitted.append((function, args, kwargs))
            return SimpleNamespace(done=lambda: True, result=lambda: None)

    def _kick_off(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr(daemon, "_graph_kickoff_pool", ImmediateExecutor())
    monkeypatch.setattr(daemon, "_kick_off_unstarted_pool_graph", _kick_off)
    monkeypatch.setattr(daemon, "_release_progress_stalled_tasks", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_watch_unclaimed_ready_tasks", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_watch_undrivable_closure_tasks", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_dispatch_subagent_fanout", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_continue_authoritative_graphs", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_continue_idle_host_graph", lambda *a, **k: None)
    monkeypatch.setattr(daemon, "_continue_idle_global_graph", lambda *a, **k: None)

    daemon._process_engagement_once(
        _SwitchablePoolClient(enabled=True, paused=False),
        {"engagement_id": "eng-x", "metrics": {}, "current_phase": "asset_discovery"},
        global_running_hosts=0,
    )

    assert len(submitted) == 1
    assert submitted[0][0] is _kick_off


def test_a_finished_run_with_an_off_pool_does_not_re_run_the_settle() -> None:
    """A pool that is already off decided this already; re-deciding it spams the log forever."""

    def _settle_calls(*, enabled: bool, paused: bool) -> list[str]:
        daemon = _daemon()
        client = _SwitchablePoolClient(enabled=enabled, paused=paused)
        calls: list[str] = []
        daemon._release_progress_stalled_tasks = lambda *a, **k: None
        daemon._watch_unclaimed_ready_tasks = lambda *a, **k: None
        daemon._watch_undrivable_closure_tasks = lambda *a, **k: None
        daemon._dispatch_subagent_fanout = lambda *a, **k: None
        daemon._dispatch_closure_work = lambda *a, **k: None
        daemon._finished_engagement_leftover_tasks = lambda *a, **k: ()
        daemon._settle_completed_engagement_pool = lambda *a, **k: calls.append("settle")
        daemon._reopen_settled_engagement_for_new_work = lambda *a, **k: calls.append("reopen")
        daemon._process_engagement_once(
            client,
            {
                "engagement_id": "eng-x",
                "metrics": {"latest_graph_run_status": "completed"},
                "current_phase": "host_run_review",
            },
            global_running_hosts=0,
        )
        return calls

    assert "settle" not in _settle_calls(enabled=False, paused=True), (
        "the settle ran for a pool that is already off"
    )
    assert "settle" not in _settle_calls(enabled=True, paused=True), (
        "the settle ran for a paused pool: its rows wait for the resume, nothing was decided"
    )
    assert "settle" in _settle_calls(enabled=True, paused=False), (
        "the pin would pass even if the settle never ran at all"
    )


def test_an_advance_reports_what_it_cost() -> None:
    daemon = _daemon()
    daemon._report_advance_cost(
        "eng-x",
        source="idle",
        elapsed_seconds=123.8,
        response={
            "metrics": {"executed_node_count": 3},
            "host_stage_materializations": [{"created_task_ids": ["t1", "t2"]}],
        },
    )
    assert daemon._advance_last_cost["eng-x"] == (123.8, 3, 2)

    daemon._report_advance_cost("eng-y", source="idle", elapsed_seconds=1.0, response={})
    assert daemon._advance_last_cost["eng-y"] == (1.0, 0, 0)
