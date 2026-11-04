from __future__ import annotations

import socket
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from agent.core.common import safe_int, utc_now_iso
from netsec_agent_framework.host_target_loop import host_target_runner_active
from .agent_worker_runner import (
    MAX_CONTRACT_AUTO_RETRIES,
    AgentWorkerExecutionError,
    AgentWorkerRunnerConfig,
    _TaskExecutionTrace,
    run_agent_worker_runner,
)
from .agent_runtime_config import load_agent_runtime_limits
from .agent_interrupts import signal_agent_task_interrupt
from .agent_runtime import _current_utc_time
from .runner_helpers import is_persistent_run_agent
from .worker_pool_runner import UrlLibJsonHttpClient


_ACTIVE_PHASES = {
    "stage2_handoff", "web_surface_assessment", "host_run_start",
    "host_pentest_running", "reporting",
}

# A pool kickoff is an operator-start signal, not a way to turn every historical
# non-terminal projection back on.  Review/confirmation phases wait for the
# operator; only an execution phase may start a missing generation.
_POOL_KICKOFF_PHASES = _ACTIVE_PHASES | {"asset_discovery"}

# Operator decision/review phases are not daemon work. A graph interrupted at
# stage1_summary, for example, is waiting for target selection or an explicit
# resume; polling it after every restart only re-runs old generations and delays
# live projects.
_OPERATOR_REVIEW_PHASES = {
    "scope_confirmation",
    "stage1_summary",
    "host_run_review",
    "completed",
    "cancelled",
    "failed",
}

# A global graph with no running/prepared Host run and no worker for a day is a
# parked historical projection, not live work.  It must not consume scheduler
# polls or graph kickoffs ahead of a newly created engagement.
_DAEMON_STALE_NO_HOST_ENGAGEMENT_SECONDS = 12 * 60 * 60


def _timestamp_epoch(value: Any) -> float:
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except Exception:  # noqa: BLE001 - an unreadable timestamp contributes no age
        return 0.0


def _row_risk_mode(row: dict[str, Any]) -> str:
    scope = row.get("scope_snapshot")
    if isinstance(scope, Mapping):
        return str(scope.get("risk_mode") or "")
    return str(getattr(scope, "risk_mode", "") or "")

#: How many graph nodes one advance may execute.  The node handlers run in process, so an
#: advance's duration is what its slowest model turn decides, and the driver's cadence is a
#: minute.  Measured on eng_accept_20260919_dvwa_full_r23: advances asked for 24 nodes,
#: took 527s -> 638s -> over 900s as the run grew, timed out at the HTTP layer, and the
#: daemon stacked more of them on the same ledger.  A smaller batch finishes inside the
#: timeout and the cadence drives the rest.
_GRAPH_ADVANCE_MAX_NODES = 8

#: How many advances in a row may create no work at all before a pool with open obligations
#: is allowed to settle.  The ledger is the run's completion criterion (see
#: ``_settle_completed_engagement_pool``), so "no work created" is the reading that says the
#: loop cannot make progress; the settle then names the gap it left instead of hiding it
#: behind "every Host run is terminal".
_SETTLE_AFTER_NOOP_STREAK = 6

#: Seconds of quiet on a fully terminal board after which a ledger that still owes work gets
#: its named gaps, whether or not this process saw the streak.  Durable where the streak is not.
_SETTLE_AFTER_QUIET_SECONDS = 900.0


@dataclass(frozen=True)
class WorkerSubmissionSpec:
    """One worker to submit this poll.

    kind == "run"  -> a host-run worker (serial per run, claim scoped to that run)
    kind == "lane" -> an independent stage-1/coordination worker (no run scope)
    """

    kind: str
    host_run_id: str | None = None
    runner_index: int = 0


def _is_real_ready_task(task: Any) -> bool:
    """A task that can actually be worked: ready and not a read-model projection.

    Derived projections and ``projection_only`` records are UI read-models;
    they must never generate worker demand, occupy slots, or be claimed.
    """

    if not isinstance(task, dict):
        return False
    if str(task.get("status") or "") != "ready":
        return False
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    if str(metadata.get("source") or "").strip().lower() == "derived_projection":
        return False
    if str(metadata.get("execution_owner") or "").strip().lower() in {
        "projection_only",
        "control_plane_direct",
    }:
        return False
    if bool(metadata.get("contract_retries_exhausted")):
        return False
    return True


def _is_projection_row(row: dict[str, Any]) -> bool:
    """True for UI read-model rows (derived worker plan), which nothing executes.

    Same rule `_is_real_ready_task` applies, exposed for callers that reason
    about *any* status rather than just "ready".
    """

    metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    if str(metadata.get("source") or "").strip().lower() == "derived_projection":
        return True
    return str(metadata.get("execution_owner") or "").strip().lower() in {
        "projection_only",
        "control_plane_direct",
    }


def _engagement_pool_allows_polling(row: dict[str, Any]) -> bool:
    """Whether a row's pool switch permits daemon demand.

    A disabled or paused pool with no running Host run is intentionally idle.
    Old projects whose phase still reads ``stage2_handoff`` must not consume a
    daemon poll slot (and delay live work) when their pool is off.
    """

    pool = row.get("worker_pool")
    if not isinstance(pool, dict):
        return True
    pool_active = bool(pool.get("enabled", True)) and not bool(pool.get("paused", False))
    if pool_active:
        return True
    metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
    return safe_int(metrics.get("running_host_run_count"), default=0) > 0


def _engagement_row_needs_polling(row: dict[str, Any]) -> bool:
    """Whether the daemon should build a runtime snapshot for this project."""

    metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
    running = safe_int(metrics.get("running_host_run_count"), default=0)
    phase = str(row.get("current_phase") or "")
    if phase == "cancelled":
        return False
    if not _engagement_pool_allows_polling(row):
        return False
    if running > 0:
        return True
    prepared = safe_int(metrics.get("prepared_host_run_count"), default=0)
    if (
        prepared == 0
        and phase in _POOL_KICKOFF_PHASES
        and not bool(row.get("ready_for_handoff"))
        and time.time() - _timestamp_epoch(row.get("created_at"))
        > _DAEMON_STALE_NO_HOST_ENGAGEMENT_SECONDS
        and str(metrics.get("latest_graph_run_status") or "") == "waiting_worker"
    ):
        return False
    if _row_structurally_finished(row):
        return False
    if phase in _ACTIVE_PHASES:
        return True
    if phase in _OPERATOR_REVIEW_PHASES:
        auto_handoff_ready = bool(row.get("ready_for_handoff")) and _row_risk_mode(row) == "open_mode"
        return bool(metrics.get("explicit_node_recovery") or auto_handoff_ready)
    if phase == "asset_discovery":
        graph_status = str(metrics.get("latest_graph_run_status") or "").strip()
        if graph_status:
            fresh_waiting_worker = (
                graph_status == "waiting_worker"
                and (
                    time.time() - _timestamp_epoch(row.get("created_at"))
                    <= _DAEMON_STALE_NO_HOST_ENGAGEMENT_SECONDS
                    or prepared > 0
                    or bool(row.get("ready_for_handoff"))
                )
            )
            return fresh_waiting_worker
    return True


def _prioritize_explicit_recovery_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Put drivable explicit recovery rows first without dropping other work.

    Recovery is a scheduling priority, not an exclusive lane. Returning only
    the recovery rows starved every newly started engagement whenever a stale
    ``explicit_node_recovery`` flag survived a terminal Host run.
    """

    explicit_ids = {
        str(row.get("engagement_id") or "").strip()
        for row in rows
        if _explicit_recovery_row_is_drivable(row)
    }
    if not explicit_ids:
        return rows
    return sorted(
        rows,
        key=lambda row: str(row.get("engagement_id") or "").strip() not in explicit_ids,
    )


def _explicit_recovery_row_is_drivable(row: dict[str, Any]) -> bool:
    """Whether an explicit recovery row can still produce work this poll."""

    if str(row.get("current_phase") or "").strip() == "cancelled":
        return False
    metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
    if not bool(metrics.get("explicit_node_recovery")):
        return False
    if safe_int(metrics.get("running_host_run_count"), default=0) > 0:
        return True
    if safe_int(metrics.get("prepared_host_run_count"), default=0) > 0:
        return True
    host_run_count = safe_int(metrics.get("host_run_count"), default=0)
    if host_run_count <= 0:
        return True
    terminal_host_runs = sum(
        safe_int(metrics.get(key), default=0)
        for key in (
            "completed_host_run_count",
            "failed_host_run_count",
            "cancelled_host_run_count",
        )
    )
    return terminal_host_runs < host_run_count


def _rows_of(value: Any) -> list[dict[str, Any]]:
    """Task rows from whatever sequence the caller actually holds.

    The poll hands these helpers a **tuple** (``_run_engagement_workers``
    returns tuples) while HTTP snapshots hand them lists.  Guards written as
    ``isinstance(value, list)`` therefore silently disabled real recovery paths
    in production: the global idle-advance that the stage-4 finding introduced,
    the "does this engagement still have active work" cadence check and the
    finished-project latch were all dead code.  One helper, both shapes, used at
    every one of those call sites.
    """

    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, dict)]
    return []


def _retry_chain_rows(rows: list[dict[str, Any]], task_id: str) -> tuple[dict[str, Any], ...]:
    """Return the full retry family for a task (ancestors, self, descendants).

    The retry endpoint keeps the source parked as ``deferred`` and links every
    successor through ``source_task_id``.  Reasoning only about the source's
    own ``attempt`` field lets a source with attempt=3 spawn an unbounded
    sequence of attempt=4 successors, so the cap must be computed across the
    whole family: ancestors, the task itself and every descendant.
    """

    by_id = {str(item.get("task_id") or ""): item for item in rows if isinstance(item, dict)}
    family: dict[str, dict[str, Any]] = {}

    # Ancestors (walk up source_task_id links).
    current = str(task_id or "").strip()
    while current:
        row = by_id.get(current)
        if row is None:
            break
        family[current] = row
        current = str(row.get("source_task_id") or "").strip()
        if current in family:
            break

    # Descendants (walk down source_task_id links, breadth-first).
    frontier = [str(task_id or "").strip()]
    while frontier:
        next_frontier: list[str] = []
        for current_id in frontier:
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if str(row.get("source_task_id") or "") != current_id:
                    continue
                child_id = str(row.get("task_id") or "")
                if child_id and child_id not in family:
                    family[child_id] = row
                    next_frontier.append(child_id)
        frontier = next_frontier

    return tuple(family.values())


def _worker_stopped_deferral(task: dict[str, Any]) -> bool:
    """A deferred task interrupted by a worker/daemon stop is a crash artifact.

    The task itself did not fail: a restart killed the model stream mid-turn.
    Leaving it deferred parks the node forever; promoting it back to ready
    lets a fresh worker claim it without consuming an extra retry slot.
    """

    if str(task.get("status") or "").strip().lower() != "deferred":
        return False
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    blockers = tuple(
        str(item).strip().lower()
        for item in (*task.get("blockers", ()), *metadata.get("blockers", ()))
        if str(item).strip()
    )
    return "worker_stopped" in blockers or "worker_stopped" == str(
        metadata.get("interrupt_reason") or ""
    ).strip().lower()


def _chain_has_active_member(chain: tuple[dict[str, Any], ...]) -> bool:
    active_statuses = {"ready", "running", "leased", "claimed", "queued", "started"}
    return any(
        str(item.get("status") or "").strip().lower() in active_statuses
        for item in chain
    )


def _retry_root_id(rows: list[dict[str, Any]], task_id: str) -> str:
    by_id = {str(item.get("task_id") or ""): item for item in rows if isinstance(item, dict)}
    root = str(task_id or "")
    seen: set[str] = set()
    current = root
    while current and current in by_id and current not in seen:
        seen.add(current)
        root = current
        current = str(by_id[current].get("source_task_id") or "").strip()
    return root


def plan_worker_submissions(
    *,
    tasks: tuple[dict[str, Any], ...],
    active_run_ids: set[str],
    active_lane_count: int,
    max_parallel: int,
) -> tuple[WorkerSubmissionSpec, ...]:
    """Decide which workers this poll should submit.

    Rules (same-run serial, cross-run parallel):
    - A host run has at most one active run-worker; serial per run is enforced
      by never submitting a second worker for a run that already has one.
    - Different runs may run in parallel (each is an isolated evidence space).
    - Stage-1/independent lanes fill the remaining slots up to max_parallel.
    - Only real (non-projection) ready tasks create demand.
    """

    run_demand: set[str] = set()
    lane_demand = False
    critical_lane_demand = False
    for task in tasks:
        if not _is_real_ready_task(task):
            continue
        metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        run_id = str(task.get("host_run_id") or "")
        if metadata.get("host_stage_run_agent") and run_id:
            # 1.3A: the persistent run-agent task is the only executable Host
            # stage unit; node tasks are UI projections and create no demand.
            run_demand.add(run_id)
        elif metadata.get("host_stage_node") and run_id:
            # Legacy node tasks still create demand while a run agent does not
            # exist yet (migration safety), but never in parallel with one.
            run_demand.add(run_id)
        elif not metadata.get("host_stage_node"):
            worker_kind = str(task.get("worker_kind") or "")
            graph_node_id = str(metadata.get("graph_node_id") or "")
            if worker_kind == "host_handoff" or graph_node_id == "decide":
                critical_lane_demand = True
            else:
                lane_demand = True
    specs: list[WorkerSubmissionSpec] = []
    index = 0
    base_capacity = max(0, max_parallel - active_lane_count - len(active_run_ids))
    for run_id in sorted(run_demand - active_run_ids):
        if len(specs) >= base_capacity and not (active_lane_count >= max_parallel and not specs):
            break
        specs.append(WorkerSubmissionSpec(kind="run", host_run_id=run_id, runner_index=index))
        index += 1
    lane_free = max(0, base_capacity - len(specs))
    if critical_lane_demand and not any(s.kind == "lane" for s in specs):
        specs.append(WorkerSubmissionSpec(kind="lane", host_run_id=None, runner_index=index))
    elif lane_demand and lane_free > 0:
        specs.append(WorkerSubmissionSpec(kind="lane", host_run_id=None, runner_index=index))
    return tuple(specs)


@dataclass
class AgentWorkerDaemonState:
    status: str = "created"
    started_at: str = ""
    last_poll_at: str = ""
    last_success_at: str = ""
    last_error_at: str = ""
    last_error: str = ""
    poll_count: int = 0
    engagement_count: int = 0
    raw_engagement_count: int = 0
    active_host_run_count: int = 0
    claimed_count: int = 0
    completed_count: int = 0
    failed_count: int = 0
    engagement_error_count: int = 0
    active_engagement_id: str = ""
    last_failed_engagement_id: str = ""
    stop_reason: str = ""
    active_run_count: int = 0
    active_lane_count: int = 0
    free_slots: int = 0
    has_ready: bool = False
    # Observability for one poll: which task ids this poll's workers handled,
    # and which run/lane workers have exceeded the wall-clock ceiling (still
    # running) so operators can tell "slow" from "dead".
    claimed_task_ids: tuple[str, ...] = ()
    overdue_worker_ids: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class AgentWorkerDaemonConfig:
    control_plane_url: str
    poll_interval_seconds: float = 2.0
    # The LangGraph coordinator releases one Host node at a time.  Letting an
    # embedded worker drain a batch races that state transition and can make a
    # later node look deferred before its real tool-loop result exists.
    max_tasks_per_engagement: int = 1
    # Hard budget on UNCACHED tokens (prompt_cache_miss + completion) for one
    # engagement. Cache-hit prompt tokens are cheap; the expensive part is the
    # cache miss + completion, which must stay under 1M. When exceeded the
    # daemon stops submitting new workers for that engagement.
    max_uncached_tokens_per_engagement: int = 1_000_000
    # Secondary net (see model_config.global_tool_call_budget).  Counted per
    # engagement because Stage 1's tools are called by derived worker tasks, not
    # by the run-agent task itself -- a per-run-agent counter never sees them.
    max_tool_calls_per_engagement: int = 2000
    # 0 disables the USD cap. When >0 the daemon also stops submitting workers
    # once the engagement's authoritative estimated cost crosses this limit.
    max_cost_per_engagement_usd: float = 0.0
    # How many independent worker threads may claim tasks for one engagement
    # in a single poll.  Each thread uses its own HTTP client and its own
    # claim lease, so concurrent subagents/workers are safe; the authoritative
    # LangGraph advance stays serialized by a daemon-level lock.  Different
    # host runs / stage-1 lanes fill these slots; one run stays strictly
    # serial (one run-agent lease at a time).  Default 4 matches the product
    # ServerSettings default and the Web worker-pool max_active_leases.
    max_parallel_tasks_per_engagement: int = 4
    max_turns_per_task: int = 16
    max_total_turns_per_task: int = 360
    agent_runtime_config_path: str = "runtime/config/agent-runtime.json"
    config_path: str = "configs/runtime.defaults.yaml"
    tools_path: str = "configs/tool-registry.yaml"
    mcp_servers_path: str = "runtime/config/mcp-connectors.yaml"
    model_secret_path: str = "runtime/secrets/model-provider.env"
    execute_tools: bool = True
    #: Long enough for one graph advance.  The advance runs its node handlers in process,
    #: and with production handlers that includes the worker's model turn, so it is
    #: minutes rather than seconds: measured on eng_accept_20260919_dvwa_full_r23 the same
    #: call took 527s, then 638s, then more than 900s as the run grew.  Against the old
    #: 360s every kickoff failed while the server finished the work anyway -- the run moved,
    #: but the daemon reported `degraded` and could not tell progress from a stall.
    http_timeout_seconds: float = 300.0
    #: One authoritative graph advance gets its own budget, and it is not retried.  The
    #: advance keeps running *in the control plane* after the client gives up, so a retry
    #: repeats work the server is already doing: measured 2026-09-21, three advance call
    #: sites x (30s timeout + 1 retry) x a dozen engagements saturated the process and timed
    #: out the live run's own advance.  Advances on eng_r23 were measured at 527s and 638s,
    #: so this ceiling is above the slowest healthy advance seen and the circuit breaker
    #: below handles the rest.
    graph_advance_timeout_seconds: float = 300.0
    max_task_wall_clock_seconds: float = 900.0
    auth_bearer_token: str | None = None
    runner_id: str = field(default_factory=lambda: f"embedded-agent-worker:{socket.gethostname()}")
    #: ``execution`` keeps the current embedded worker/daemon handshake.
    #: ``projection`` is the P5 retirement target: the daemon observes the
    #: engagement list but never claims work, advances a graph, or mutates leases.
    execution_mode: Literal["execution", "projection"] = "execution"
    # Recorded-LLM fixtures are test/demo artifacts, not product configuration:
    # they live under tests/fixtures so `configs/` stays target-neutral.
    recorded_llm_path: str = "tests/fixtures/replay/demo-full-flow.json"


class AgentWorkerDaemon:
    """Single-node product scheduler for the real LLM Agent worker.

    The daemon deliberately reuses the same HTTP contracts as an external
    supervised worker.  This keeps embedded Windows/Kali startup and later
    multi-process deployment behavior aligned instead of creating a private
    in-process execution path.
    """

    def __init__(self, config: AgentWorkerDaemonConfig) -> None:
        self.config = config
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._graph_advance_lock = threading.Lock()
        self._pool_lock = threading.Lock()
        self._pool: ThreadPoolExecutor | None = None
        self._graph_kickoff_pool = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="netsec-graph-kickoff",
        )
        self._engagement_futures: dict[str, set[Any]] = {}
        self._run_futures: dict[tuple[str, str], Any] = {}
        self._lane_future_submitted_at: dict[int, float] = {}
        self._run_future_submitted_at: dict[tuple[str, str], float] = {}
        self._state = AgentWorkerDaemonState()
        # 阶段 4 真实测试暴露：一代全局任务全部终态后，若该轮没有新的
        # worker 完成报告，daemon 永远不会再推进 LangGraph（推进只在
        # summary.tasks 非空时触发）。 用幂等 + 防抖的收口推进补上这个
        # 窗口。
        # Idle graph advance state is per-engagement: a no-op advance in one
        # engagement must never block another engagement's generation close.
        self._last_idle_graph_advance_at: dict[str, float] = {}
        # "Pool enabled but the authoritative graph was never started" kickoff
        # debounce (see _kick_off_unstarted_pool_graph).
        self._last_pool_kickoff_at: dict[str, float] = {}
        #: Engagements whose graph advance is still running.  Three drivers can post the
        #: same ``graph:run`` (the pool kickoff, the completed-task continuation and the
        #: idle continuation) and an advance is minutes while the cadence is a minute, so
        #: without one shared marker the daemon stacks advances on the same ledger and each
        #: of them sees a timeout.  Measured on eng_accept_20260919_dvwa_full_r23.
        self._pool_kickoff_in_flight: set[str] = set()
        #: Advances that failed in a row per engagement, and until when the advance for that
        #: engagement is held back.  A graph advance that keeps timing out is not transient:
        #: retrying it is what turned a dozen finished engagements into a permanent load
        #: (measured 2026-09-21).  The break is temporary so a genuinely slow engagement is
        #: picked up again; it is logged once when it opens and once when it re-arms.
        self._advance_failure_streak: dict[str, int] = {}
        self._advance_circuit_until: dict[str, float] = {}
        #: engagement id -> (seconds, executed nodes, tasks created) of the last advance, so an
        #: operator can tell a slow graph from a stuck one without reading the log.
        self._advance_last_cost: dict[str, tuple[float, int, int]] = {}
        self._last_idle_host_advance_at: dict[str, float] = {}
        self._last_idle_host_terminal_at: dict[str, float] = {}
        self._last_worker_completion_at: dict[str, float] = {}
        self._last_progress_watchdog_at: dict[str, float] = {}
        self._last_idle_failed_advance_at: dict[str, float] = {}
        self._last_idle_graph_advance_noop: dict[str, bool] = {}
        #: Advances in a row that created no work (see _SETTLE_AFTER_NOOP_STREAK).
        self._idle_noop_streak: dict[str, int] = {}
        # Structurally finished engagements (every Host run terminal) are
        # short-circuited out of the worker loop for a long interval.  They
        # must never be auto-advanced, auto-retried or re-probed after the
        # project reached host_run_review with all runs terminal.
        self._finished_engagements: dict[str, float] = {}
        self._idle_streak: dict[str, int] = {}
        self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL = 300.0
        # Host runs whose LangGraph consumed the parked terminal node and
        # returned "completed with no executed nodes" are latched for the
        # daemon lifetime so a finished run is never re-advanced on later
        # polls (the old code retried every ~600s forever).
        self._host_run_terminal_latched: set[str] = set()
        self._budget_paused_engagements: set[str] = set()
        # Finished engagements whose stale worker-pool pause was already cleared.
        # Engagements whose pool was already settled (turned off) after they
        # reached a clean terminal state.  r8 and r9 both finished with the pool
        # still at desired_state=running and needed a manual operator stop.
        self._completed_pool_settled: set[str] = set()
        # Finished engagements whose leftover closed-task sweep already ran, so
        # the extra snapshot it needs is paid at most once per recheck interval.
        self._finished_leftover_swept: dict[str, float] = {}
        # Ready work with no claimant: first time this exact ready set was seen
        # (monotonic seconds, sorted task ids) and the signature already warned
        # about, so a real stall is reported once instead of every poll.
        self._unclaimed_ready_since: dict[str, tuple[float, tuple[str, ...]]] = {}
        self._unclaimed_ready_warned: dict[str, tuple[str, ...]] = {}
        # Closure tasks (evidence judge / report recovery) exempt from the
        # finished-project sweep so they can still run; when nothing can drive
        # them the daemon says so instead of leaving "deferred" to read as
        # "in progress".
        self._undrivable_closure_warned: dict[str, tuple[str, ...]] = {}
        # Per closure task: "" -> annotated -> retried -> blocked.  Keeps the
        # bounded response to "no driver" idempotent across polls.
        self._closure_driver_stage: dict[str, dict[str, str]] = {}
        self._UNCLAIMED_READY_WATCHDOG_SECONDS = 180.0
        # Deterministic per-channel subagent fan-out throttle.  The plan itself
        # is idempotent (dispatched categories are read back from the events),
        # so this only stops a poll storm from re-planning every 10 seconds.
        # Paused/disabled worker pools are short-circuited for a full TTL so
        # the daemon does not hammer archived engagements every poll cycle.
        self._last_pool_policy: dict[str, tuple[bool, bool, float]] = {}
        self._POOL_POLICY_TTL = 60.0
        # Per-engagement poll partition: engagements without ready/running
        # work or active worker futures are polled at a slow cadence instead
        # of every 3s, so a pile of idle/review engagements cannot serialize
        # the daemon cycle behind HTTP round-trips.
        self._engagement_poll_interval: dict[str, float] = {}
        self._engagement_last_poll_at: dict[str, float] = {}
        self._ENGAGEMENT_IDLE_POLL_INTERVAL = 60.0
        # One post-restart sync per Host run. A ready run-agent can carry a
        # node identity from before the process restarted; claiming it before
        # LangGraph rematerializes the board executes the wrong node.
        self._preclaim_host_synced: set[tuple[str, str]] = set()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._set_state(status="starting", started_at=utc_now_iso(), stop_reason="")
        self._thread = threading.Thread(
            target=self._run,
            name="netsec-agent-worker-daemon",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, timeout: float = 10.0, reason: str = "control_plane_shutdown") -> None:
        self._stop.set()
        self._set_state(status="stopping", stop_reason=reason)
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))
        if self._pool is not None:
            self._pool.shutdown(wait=False)
        self._graph_kickoff_pool.shutdown(wait=False)
        self._set_state(status="stopped", active_engagement_id="", stop_reason=reason)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            payload = self._state.as_dict()
        (
            effective_max_tasks,
            effective_max_parallel,
            effective_max_turns,
            effective_max_total_turns,
        ) = load_agent_runtime_limits(
            self.config.agent_runtime_config_path,
            fallback_max_tasks=self.config.max_tasks_per_engagement,
            fallback_max_parallel=self.config.max_parallel_tasks_per_engagement,
            fallback_max_turns=self.config.max_turns_per_task,
            fallback_max_total_turns=self.config.max_total_turns_per_task,
        )
        payload.update(
            {
                "mode": "embedded",
                "execution_mode": self.config.execution_mode,
                "online": bool(self._thread is not None and self._thread.is_alive()),
                "control_plane_url": self.config.control_plane_url,
                "poll_interval_seconds": self.config.poll_interval_seconds,
                "max_tasks_per_engagement": effective_max_tasks,
                "max_parallel_tasks_per_engagement": effective_max_parallel,
                "max_turns_per_task": effective_max_turns,
                "max_total_turns_per_task": effective_max_total_turns,
                "agent_runtime_config_path": self.config.agent_runtime_config_path,
                "config_path": self.config.config_path,
                "tools_path": self.config.tools_path,
                "model_secret_path": self.config.model_secret_path,
                "model_secret_source": "runtime_secret_file",
                "model_secret_configured": Path(self.config.model_secret_path).expanduser().exists(),
                "execute_tools": self.config.execute_tools,
                "http_timeout_seconds": self.config.http_timeout_seconds,
                "runner_id": self.config.runner_id,
                "recorded_llm_path": self.config.recorded_llm_path,
            }
        )
        return payload

    def _run(self) -> None:
        # The daemon must honor the same request budget as the runner.  The
        # previous implicit 30-second client timed out while the control plane
        # was still completing context assembly, then retried the same work.
        client = UrlLibJsonHttpClient(
            self.config.control_plane_url,
            timeout_seconds=30,
            max_retries=1,
            bearer_token=self.config.auth_bearer_token,
        )
        if self.config.execution_mode == "execution":
            # One persistent pool bounds the total thread count.  A stuck claim
            # occupies a slot only until the runner's wall-clock ceiling fires,
            # and the poll cycle never waits for every future to finish.
            self._pool = ThreadPoolExecutor(
                max_workers=max(4, self.config.max_parallel_tasks_per_engagement),
                thread_name_prefix="netsec-agent-worker-pool",
            )
        self._set_state(status="running")
        while not self._stop.is_set():
            try:
                self._poll_once(client)
            except Exception as exc:  # noqa: BLE001 - daemon reports state and retries.
                self._set_state(
                    status="degraded",
                    last_error_at=utc_now_iso(),
                    last_error=f"{type(exc).__name__}: {exc}"[:1200],
                    active_engagement_id="",
                )
            self._stop.wait(self.config.poll_interval_seconds)
        self._set_state(status="stopped", active_engagement_id="")

    def _poll_once(self, client: UrlLibJsonHttpClient) -> None:
        if self.config.execution_mode == "projection":
            (
                _poll_max_tasks,
                poll_max_parallel,
                _poll_max_turns,
                _poll_max_total_turns,
            ) = load_agent_runtime_limits(
                self.config.agent_runtime_config_path,
                fallback_max_tasks=self.config.max_tasks_per_engagement,
                fallback_max_parallel=self.config.max_parallel_tasks_per_engagement,
                fallback_max_turns=self.config.max_turns_per_task,
                fallback_max_total_turns=self.config.max_total_turns_per_task,
            )
            engagements_payload = client.get_json("/engagements?daemon=1")
            engagements = (
                engagements_payload.get("engagements")
                if isinstance(engagements_payload, dict)
                else []
            )
            rows = (
                [item for item in engagements if isinstance(item, dict)]
                if isinstance(engagements, list)
                else []
            )
            self._set_state(
                status="running",
                poll_count=self._state_value("poll_count") + 1,
                last_poll_at=utc_now_iso(),
                engagement_count=len(rows),
                active_engagement_id="",
                claimed_task_ids=(),
                has_ready=False,
                free_slots=max(
                    0,
                    poll_max_parallel - self._in_flight_worker_count(),
                ),
            )
            return
        # The scheduler only needs the model availability bit. Calling the
        # full system status here rebuilt knowledge/skill/tool projections on
        # every poll and competed with active Host workers for CPU.
        model_payload = client.get_json("/model-provider")
        model = (
            model_payload.get("model_provider")
            if isinstance(model_payload.get("model_provider"), dict)
            else {}
        )
        model_configured = bool(model.get("configured"))
        # Publish remaining worker capacity once per poll.  The per-engagement
        # path only refreshed it when an engagement actually reached the claim
        # stage, so a freshly started daemon sitting on paused engagements
        # reported ``free_slots=0`` while it was in fact completely idle --
        # misleading for operators and for health-based monitoring.
        (
            _poll_max_tasks,
            poll_max_parallel,
            _poll_max_turns,
            _poll_max_total_turns,
        ) = load_agent_runtime_limits(
            self.config.agent_runtime_config_path,
            fallback_max_tasks=self.config.max_tasks_per_engagement,
            fallback_max_parallel=self.config.max_parallel_tasks_per_engagement,
            fallback_max_turns=self.config.max_turns_per_task,
            fallback_max_total_turns=self.config.max_total_turns_per_task,
        )
        self._set_state(
            status="running" if model_configured else "waiting_for_model",
            poll_count=self._state_value("poll_count") + 1,
            free_slots=max(0, poll_max_parallel - self._in_flight_worker_count()),
        )
        if not model_configured:
            return
        engagements_payload = client.get_json("/engagements?daemon=1")
        engagements = engagements_payload.get("engagements") if isinstance(engagements_payload, dict) else []
        rows = [item for item in engagements if isinstance(item, dict)] if isinstance(engagements, list) else []
        global_running_hosts = sum(
            int((item.get("metrics") or {}).get("running_host_run_count") or 0)
            for item in rows
        )
        raw_engagement_count = len(rows)
        # Active runs first: a ready/running Host run must never wait behind a
        # long tail of old/completed engagements whose snapshot rebuilds
        # serialize the whole poll cycle.  Completed engagements are still
        # processed (idle advance / lease reap) but only after active work.
        #
        # Memory fix (2026-10-25): polling all 35+ engagements every 30 seconds
        # accumulated 8.5GB of RSS in one hour because each poll built a full
        # snapshot (events, tasks, state) for every engagement.  Terminal
        # engagements are now skipped entirely unless they have running hosts,
        # open work, or a non-terminal phase.  This is the single biggest
        # memory consumer.
        def _activity_key(row: dict[str, Any]) -> tuple[int, int, float]:
            metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
            running = int(metrics.get("running_host_run_count") or 0)
            phase = str(row.get("current_phase") or "")
            active = running > 0 or phase in _ACTIVE_PHASES
            return (
                0 if active else 1,
                -running,
                -_timestamp_epoch(row.get("created_at")),
            )

        rows.sort(key=_activity_key)
        # Skip terminal engagements: they are the memory sink.
        rows = [row for row in rows if _engagement_row_needs_polling(row)]
        rows = _prioritize_explicit_recovery_rows(rows)
        poll_has_ready = False
        self._set_state(
            status="running",
            last_poll_at=utc_now_iso(),
            engagement_count=len(rows),
            raw_engagement_count=raw_engagement_count,
            active_host_run_count=global_running_hosts,
            active_engagement_id="",
        )

        successful_engagement_count = 0
        engagement_errors: list[str] = []
        claimed_ids: list[str] = []
        now = time.monotonic()
        eligible_rows = []
        for row in rows:
            if self._stop.is_set():
                return
            engagement_id = str(row.get("engagement_id") or "").strip()
            if not engagement_id:
                continue
            metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
            running_hosts = int(metrics.get("running_host_run_count") or 0)
            phase = str(row.get("current_phase") or "")
            active_host_run = running_hosts > 0 or phase in _ACTIVE_PHASES
            if active_host_run:
                # A live Host run is never an idle project.  A polling interval
                # or finished-project latch learned before an explicit resume
                # must not survive the transition back to running: otherwise a
                # ready run-agent can sit with no lease for the full backoff
                # window (measured after a remote reboot and checkpoint resume).
                self._finished_engagements.pop(engagement_id, None)
                self._engagement_poll_interval[engagement_id] = self.config.poll_interval_seconds
            interval = self._engagement_poll_interval.get(
                engagement_id, self.config.poll_interval_seconds
            )
            last_poll = self._engagement_last_poll_at.get(engagement_id, 0.0)
            if not active_host_run and now - last_poll < interval:
                continue
            self._engagement_last_poll_at[engagement_id] = now
            # A structurally finished project that was already confirmed clean
            # is short-circuited for a long interval: no snapshot, no worker
            # claim, no graph advance.  The latch expires so the daemon still
            # re-checks cheaply (report lifecycle or an operator resume becomes
            # visible), but a finished project must never hold the poll queue.
            finished_latch_at = self._finished_engagements.get(engagement_id, 0.0)
            if finished_latch_at and now - finished_latch_at < self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL:
                self._engagement_poll_interval[engagement_id] = self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL
                continue
            # First poll for a structurally finished engagement can be skipped:
            # no active work exists and a full lightweight snapshot (~8s) should
            # not hold up active projects. They are revisited on the idle
            # interval (report_writer/cleanup still get picked up there).
            # Rows without phase/metrics (unknown state) are NEVER skipped:
            # skipping them would delay brand-new projects behind the idle
            # interval.
            if (
                last_poll == 0.0
                and running_hosts == 0
                and phase not in _ACTIVE_PHASES
                and _row_structurally_finished(row)
            ):
                self._engagement_poll_interval[engagement_id] = self._ENGAGEMENT_IDLE_POLL_INTERVAL
                continue
            eligible_rows.append(row)
        # Parallel engagement processing: worker claims/snapshots dominate poll
        # latency and a serial loop makes active projects wait minutes behind
        # old/completed engagements. Graph advancement stays serialized by
        # _graph_advance_lock inside _process_engagement_once.
        max_parallel = min(3, max(1, len(eligible_rows) or 1))
        if eligible_rows:
            with ThreadPoolExecutor(max_workers=max_parallel) as pool:
                results = list(
                    pool.map(
                        lambda row: self._process_engagement_once(
                            client,
                            row,
                            global_running_hosts=global_running_hosts,
                        ),
                        eligible_rows,
                    )
                )
            for result in results:
                claimed_ids.extend(result["claimed_ids"])
                engagement_errors.extend(result["errors"])
                successful_engagement_count += result["success"]
                poll_has_ready = poll_has_ready or bool(result.get("has_ready"))
        self._set_state(
            claimed_task_ids=tuple(dict.fromkeys(claimed_ids)),
            has_ready=poll_has_ready,
        )
        if engagement_errors:
            self._set_state(
                status="degraded",
                last_success_at=utc_now_iso() if successful_engagement_count else self.snapshot().get("last_success_at", ""),
                last_error=" | ".join(engagement_errors)[-1200:],
                active_engagement_id="",
            )
        else:
            prior = self.snapshot()
            # A worker-future failure is recorded (and isolated) without
            # degrading the daemon, but it must stay visible in the state so
            # the operator can see which engagement failed last.
            had_worker_error = bool(prior.get("last_error") or "")
            self._set_state(
                status="running",
                last_success_at=utc_now_iso(),
                last_error=prior.get("last_error", "") if had_worker_error else "",
                last_failed_engagement_id=(
                    prior.get("last_failed_engagement_id", "") if had_worker_error else ""
                ),
                active_engagement_id="",
            )

    def _escalated_idle_interval(self, engagement_id: str) -> float:
        """Back off idle engagements 60s -> 120s -> ... capped at 5 minutes."""
        streak = int(self._idle_streak.get(engagement_id, 0)) + 1
        self._idle_streak[engagement_id] = streak
        return min(
            self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL,
            self._ENGAGEMENT_IDLE_POLL_INTERVAL * streak,
        )

    def _terminal_host_run_ids(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> set[str]:
        """Host runs whose durable rows must not create worker demand.

        The lease endpoint enforces the same rule, but stopping at the lease
        boundary still submits a no-op worker and leaves ``has_ready`` true.
        The daemon therefore removes those rows before planning submissions.
        A failed host-run read does not block live work: the lease boundary
        remains the hard guard.
        """

        run_ids = {
            str(row.get("host_run_id") or "")
            for row in _rows_of(tasks)
            if str(row.get("host_run_id") or "")
        }
        if not run_ids:
            return set()
        try:
            payload = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/host-runs"
            )
        except Exception:  # noqa: BLE001 - the claim boundary remains authoritative.
            return set()
        records = payload.get("host_runs") if isinstance(payload, dict) else ()
        if not isinstance(records, (list, tuple)):
            return set()
        return {
            str(record.get("run_id") or "")
            for record in records
            if isinstance(record, dict)
            and str(record.get("status") or "").lower()
            in {"succeeded", "budget_exhausted", "failed", "cancelled"}
        }

    def _run_engagement_workers(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        demo_mode: bool = False,
        global_running_host_runs: int = 0,
        own_running_host_runs: int = 0,
        structurally_finished: bool = False,
        uncached_llm_tokens: int = 0,
        estimated_cost_usd: float = 0.0,
        tool_call_count: int = 0,
        pool_policy: Any = None,
        current_phase: str = "",
        latest_graph_run_status: str = "",
    ) -> list[Any]:
        """Claim and run tasks for one engagement without blocking on stragglers.

        Each poll reaps expired leases, collects previously submitted worker
        futures that finished, and submits new claims up to the engagement's
        parallel ceiling.  Stuck workers occupy a bounded pool slot until the
        runner wall-clock ceiling releases their lease, so one poisoned task
        can never freeze the whole daemon cycle.

        ``pool_policy`` is the switch that came with the engagement list.  The poll already
        read every project's row once, so reading the switch per project again was a second,
        heavier source for one fact: the endpoint derives it from the event stream *and*
        builds a whole runtime snapshot, and the daemon only needs ``enabled``/``paused``.
        Passing it in keeps one reading per poll; a caller that has no switch (an older
        control plane, or a direct caller) leaves it ``None`` and the endpoint is read as
        before -- and an unreadable switch still runs nothing.
        """

        if isinstance(pool_policy, dict):
            policy = pool_policy
        else:
            try:
                pool_status = client.get_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/worker-pool"
                )
            except Exception:  # noqa: BLE001 - never run tasks when the policy is unknown.
                # Fail closed: if the worker-pool policy cannot be read (control
                # plane overloaded, transient HTTP error), do NOT fall back to
                # "enabled". A paused engagement must never be resumed by a failed
                # preflight; doing so caused runaway retry loops that pegged CPU
                # and burned model tokens on archived lab runs.
                return [], ()
            policy = pool_status.get("policy") if isinstance(pool_status, dict) else {}
        now = time.monotonic()
        self._last_pool_policy[engagement_id] = (
            bool(policy.get("enabled", True)),
            bool(policy.get("paused", False)),
            now,
        )
        # An operator resume (or a raised budget followed by resume) must clear
        # the budget-pause latch so a later budget exhaustion can pause the pool
        # again instead of being silently swallowed by the previous latch.
        if not bool(policy.get("paused", False)):
            self._budget_paused_engagements.discard(engagement_id)
        # The budget gate only applies to a *running* pool: a disabled pool has
        # no workers to pause, and pausing one is how r7/r12s -- long-finished
        # runs the operator had disabled -- came back with ``enabled=True``
        # (2026-09-16 09:07:49, actor ``embedded_agent_worker``, right after the
        # global gate was lowered to $0.05).  Everything after this block (the
        # leftover sweep for a finished project) must still run for a stopped
        # pool, so this is a condition on the gate, not an early return.
        pool_enabled = bool(policy.get("enabled", True))
        if pool_enabled and self.config.max_uncached_tokens_per_engagement > 0 and uncached_llm_tokens >= self.config.max_uncached_tokens_per_engagement:
            self._set_state(
                last_error=f"{engagement_id}: uncached token budget exhausted ({uncached_llm_tokens} >= {self.config.max_uncached_tokens_per_engagement})",
                last_error_at=utc_now_iso(),
            )
            self._pause_engagement_on_budget_exhaustion(
                client,
                engagement_id,
                "uncached token budget exhausted",
            )
            return [], ()
        if pool_enabled and self.config.max_cost_per_engagement_usd > 0 and estimated_cost_usd >= self.config.max_cost_per_engagement_usd:
            self._set_state(
                last_error=f"{engagement_id}: engagement cost budget exhausted (${estimated_cost_usd:.6f} >= ${self.config.max_cost_per_engagement_usd:.6f})",
                last_error_at=utc_now_iso(),
            )
            self._pause_engagement_on_budget_exhaustion(
                client,
                engagement_id,
                "engagement cost budget exhausted",
            )
            return [], ()
        if pool_enabled and self.config.max_tool_calls_per_engagement > 0 and tool_call_count >= self.config.max_tool_calls_per_engagement:
            # Secondary net for a pathological tool loop.  Counted per
            # engagement: Stage 1's tools are called by derived worker tasks, so
            # a per-run-agent counter never sees them (recorded: a run issued 595
            # tool calls, 340 of them identical curl retries).
            self._set_state(
                last_error=(
                    f"{engagement_id}: tool-call budget exhausted "
                    f"({tool_call_count} >= {self.config.max_tool_calls_per_engagement})"
                ),
                last_error_at=utc_now_iso(),
            )
            self._pause_engagement_on_budget_exhaustion(
                client,
                engagement_id,
                "tool-call budget exhausted",
            )
            return [], ()
        # Hygiene that does not consume work must run *before* the pool policy
        # gate.  The completion sweep used to sit behind it, so the one state it
        # exists for -- a finished engagement whose pool was already stopped
        # (the auto-stop, or an operator) -- was the state it never ran in: r10
        # sat with an open `blocked` subagent task and 2 blockers for hours,
        # which also kept `_runtime_tasks_cleanly_terminal` false forever so the
        # project never latched clean.
        pool_off_or_paused = not bool(policy.get("enabled", True)) or bool(
            policy.get("paused", False)
        )
        if pool_off_or_paused:
            if structurally_finished:
                # A finished engagement still owes its reader a report, and that is
                # the only leftover work that has to happen -- so it is dispatched
                # directly, and the pool policy is left exactly as the operator set
                # it.  This poll used to *clear the pause* to reach the report, which
                # made the whole board live again: the run's supervisor, run agents
                # and stage lanes became claimable a second time, so finished
                # baselines were re-driven and their task boards refilled poll after
                # poll (observed live: a finished engagement carried open tasks
                # again after 146 polls, and r21's closure retries kept being
                # re-created after the run ended).
                #
                # Order matters: the report is dispatched *before* the sweep, because
                # the sweep retires every leftover on a terminal engagement --
                # including the report-writer projection it is about to hand off.
                self._dispatch_closure_work(client, engagement_id=engagement_id)
                leftover_tasks = self._finished_engagement_leftover_tasks(
                    client, engagement_id=engagement_id
                )
                if leftover_tasks:
                    self._supersede_finished_engagement_lane_tasks(
                        client, engagement_id=engagement_id, tasks=leftover_tasks
                    )
                return [], leftover_tasks
            if not bool(policy.get("enabled", True)):
                # Disabled is not "paused": a pause is a resume waiting to happen, a
                # disabled pool is the statement that nothing will drive this board again.
                # The branch above only converges a *structurally finished* engagement, and
                # an engagement whose Host run is merely paused never becomes that -- so its
                # rows stayed open forever.  Measured 2026-09-21: three engagements disabled
                # days earlier still carried 27 non-terminal rows between them (r7 alone:
                # 6 ready + 1 running + 14 planned, report_writer and evidence judge among
                # them) at zero active leases, and the console read them as work in flight.
                return [], self._converge_disabled_board(client, engagement_id=engagement_id)
            # Operator paused/disabled the runtime worker pool (e.g. from the
            # cockpit pause control). The embedded daemon honors it: paused
            # sessions/tasks stay queued until resumed.
            # A pause must not preserve a lease from a dead process. Reaping is
            # hygiene, not work execution: the sweep only releases leases that
            # expired or were heartbeated before this control-plane process
            # booted, and the paused pool still claims nothing afterwards.
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime:reap-expired-leases",
                    {
                        "actor_id": "embedded_agent_worker",
                        "reason": "paused pool hygiene: release leases from a dead worker process",
                        "task_ids": [],
                    },
                )
            except Exception:  # noqa: BLE001 - paused pools must not resume because hygiene failed.
                pass
            return [], ()
        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - snapshot preflight is best-effort.
            snapshot = {}
        tasks = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        terminal_host_run_ids = self._terminal_host_run_ids(
            client,
            engagement_id=engagement_id,
            tasks=tasks,
        )
        if terminal_host_run_ids:
            tasks = tuple(
                row
                for row in _rows_of(tasks)
                if not str(row.get("host_run_id") or "") or str(row.get("host_run_id") or "") not in terminal_host_run_ids
            )
        preclaim_sync = self._preclaim_sync_ready_host_run_agents(
            client,
            engagement_id=engagement_id,
            tasks=tasks,
        )
        if preclaim_sync is False:
            # A failed synchronization may still be running server-side after a
            # client timeout. Claiming in the same poll recreates worker/graph
            # overlap; the next poll retries the lightweight sync.
            tasks = ()
        elif preclaim_sync:
            try:
                snapshot = client.get_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
                )
                tasks = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
            except Exception:  # noqa: BLE001 - claim the previously observed board.
                pass
        if isinstance(tasks, list):
            report_writer_tasks = [
                item for item in tasks if isinstance(item, dict) and _is_report_writer_task(item) and str(item.get("status") or "").lower() == "ready"
            ]
            if own_running_host_runs == 0:
                for report_task in report_writer_tasks[:1]:
                    self._dispatch_report_writer_task(client, engagement_id=engagement_id, task=report_task)
            tasks = tuple(
                item for item in tasks if not (isinstance(item, dict) and _is_report_writer_task(item))
            )
        # Single Host-run concurrency guard: when any engagement is already
        # running a Host proof-loop and this engagement is not the owner, do not
        # claim Host proof-loop tasks in this poll. Web/ASM work still proceeds.
        # The global count is computed once per daemon poll in _poll_once (the
        # full /engagements response is expensive and must not be re-fetched
        # per engagement).
        if global_running_host_runs >= 1 and own_running_host_runs == 0:
            tasks = tuple(
                item
                for item in tasks
                if not _is_host_proof_task(item)
                or bool((item.get("metadata") or {}).get("host_stage_run_agent"))
            )
        # The pool owns "a generation is running or one is started", not the claim
        # path.  A fresh engagement with no claimable task used to depend on a claim
        # succeeding before anything called the graph kickoff, so an enabled pool could
        # sit next to a run that never started (measured: six minutes, zero
        # generations).  The kickoff itself refuses while real work is active and is
        # debounced per engagement, so this is the same rule for the first generation
        # and for the re-drive after the lane goes idle.
        # A running Host subgraph owns execution.  Starting the global graph
        # beside it replays enumeration and burns control-plane model hooks
        # without producing a claimable worker task.
        if not structurally_finished and own_running_host_runs == 0:
            self._graph_kickoff_pool.submit(
                self._kick_off_unstarted_pool_graph,
                client,
                engagement_id=engagement_id,
                rows=tasks,
                phase=current_phase,
                latest_graph_run_status=latest_graph_run_status,
            )
        try:
            client.post_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime:reap-expired-leases",
                {
                    "actor_id": "embedded_agent_worker",
                    "reason": "daemon poll reaps stale leases before the next claim",
                    # AgentRuntimeLeaseSweepRequest is extra=forbid: sending
                    # unknown keys made every reap 422 and stale leases were
                    # never released, parking runs as "running" forever.
                    "task_ids": [],
                },
            )
        except Exception:  # noqa: BLE001 - reap is best-effort per poll.
            pass
        if not structurally_finished:
            self._auto_retry_repairable_tasks(client, engagement_id=engagement_id, tasks=tasks)
        (
            max_tasks,
            max_parallel,
            max_turns,
            max_total_turns,
        ) = load_agent_runtime_limits(
            self.config.agent_runtime_config_path,
            fallback_max_tasks=self.config.max_tasks_per_engagement,
            fallback_max_parallel=self.config.max_parallel_tasks_per_engagement,
            fallback_max_turns=self.config.max_turns_per_task,
            fallback_max_total_turns=self.config.max_total_turns_per_task,
        )

        def _collect_done(future: Any) -> Any:
            """Return the worker summary, or record the failure and continue.

            A failed worker future must never raise through the poll cycle:
            that would put the whole daemon into degraded state and silently
            stop claiming every other engagement.
            """
            try:
                return future.result()
            except Exception as exc:  # noqa: BLE001 - isolate one worker failure.
                self._set_state(
                    last_failed_engagement_id=engagement_id,
                    last_error=f"{engagement_id}: worker future: {type(exc).__name__}: {exc}"[:1200],
                    last_error_at=utc_now_iso(),
                )
                return None

        completed: list[Any] = []
        with self._pool_lock:
            # Reap finished lane workers.
            active = self._engagement_futures.setdefault(engagement_id, set())
            done = {future for future in active if future.done()}
            for future in done:
                active.discard(future)
                self._lane_future_submitted_at.pop(id(future), None)
                result = _collect_done(future)
                if result is not None:
                    completed.append(result)
            # Reap finished run workers (one per host run).
            stale_runs = [
                key
                for key, future in self._run_futures.items()
                if key[0] == engagement_id and future.done()
            ]
            for key in stale_runs:
                future = self._run_futures.pop(key)
                self._run_future_submitted_at.pop(key, None)
                result = _collect_done(future)
                if result is not None:
                    completed.append(result)
            # Wall-clock watchdog (1.3A): workers that exceeded the runner
            # ceiling are treated as dead, not slow.  Their futures are dropped
            # (a late result must not drive graph continuation) and their
            # leases are released so the next poll re-claims the run agent.
            wall_ceiling = self.config.max_task_wall_clock_seconds
            now = time.monotonic()
            overdue: list[str] = []
            overdue_run_keys: list[tuple[str, str]] = []
            overdue_lane_futures: list[Any] = []
            for key, submitted_at in list(self._run_future_submitted_at.items()):
                future = self._run_futures.get(key)
                if (
                    key[0] == engagement_id
                    and future is not None
                    and not future.done()
                    and now - submitted_at > wall_ceiling
                ):
                    overdue.append(str(key[1]))
                    # A target loop that is still executing in this process is
                    # slow, not dead.  Releasing its lease while the thread is
                    # alive lets a second runner claim the same run; the old
                    # thread then continues in parallel and can overwrite the
                    # healthy run as failed.  Keep ownership until the loop
                    # actually exits or the process dies and the lease expires.
                    if not host_target_runner_active(str(key[1])):
                        overdue_run_keys.append(key)
            for future, submitted_at in list(self._lane_future_submitted_at.items()):
                if future in active and not future.done() and now - submitted_at > wall_ceiling:
                    overdue.append("lane")
                    overdue_lane_futures.append(future)
            for key in overdue_run_keys:
                self._run_futures.pop(key, None)
                self._run_future_submitted_at.pop(key, None)
            for future in overdue_lane_futures:
                if future in active:
                    active.discard(future)
                self._lane_future_submitted_at.pop(id(future), None)
            active_run_ids = {
                run_id
                for (eng, run_id), future in self._run_futures.items()
                if eng == engagement_id and not future.done()
            }
            active_lane_count = len(active)
            # A structurally finished project must not claim leftover Host
            # proof-loop workers (that re-opened completed runs, burned tokens
            # and kept old projects in the poll queue forever).  Completion
            # closure tasks -- project-level Evidence Judge and report
            # recovery -- are still claimable: they promote validated tool
            # evidence into confirmed findings and must not be left ready
            # forever.  Report writer is handled separately (direct trigger +
            # idempotent daemon fallback).
            if not structurally_finished:
                # Same run stays serial (one run-worker per run); different runs
                # and stage-1 lanes share the remaining slots up to max_parallel.
                claim_tasks = tasks
            else:
                # Finished projects keep only closure work (project-level
                # evidence judge / report recovery); never-claimed lane
                # materialisations are retired so the project stops looking
                # "open" in runtime accounting and projections.
                self._supersede_finished_engagement_lane_tasks(
                    client,
                    engagement_id=engagement_id,
                    tasks=tasks,
                )
                claim_tasks = tuple(task for task in tasks if _is_closure_task(task))
            # has_ready must reflect what this poll can actually claim; stale
            # ready tasks on structurally finished projects (e.g. a failed run's
            # run-agent) are deliberately excluded and must not block the project
            # preflight gate.
            has_ready = any(_is_real_ready_task(task) for task in claim_tasks)
            specs = plan_worker_submissions(
                tasks=claim_tasks,
                active_run_ids=active_run_ids,
                active_lane_count=active_lane_count,
                max_parallel=max_parallel,
            )
            if specs and self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=max(4, max_parallel + 2),
                    thread_name_prefix="netsec-agent-worker-pool",
                )
            for spec in specs:
                future = self._pool.submit(
                    self._run_single_worker,
                    UrlLibJsonHttpClient(
                        self.config.control_plane_url,
                        timeout_seconds=self.config.http_timeout_seconds,
                        bearer_token=self.config.auth_bearer_token,
                    ),
                    engagement_id=engagement_id,
                    runner_index=spec.runner_index,
                    max_tasks=max_tasks,
                    max_parallel=max_parallel,
                    max_turns=max_turns,
                    max_total_turns=max_total_turns,
                    host_run_id=spec.host_run_id,
                    worker_kinds=("host_pentest",) if spec.kind == "run" else (),
                    force_single_task=(spec.kind == "run"),
                    demo_mode=demo_mode,
                )
                if spec.kind == "run":
                    key = (engagement_id, spec.host_run_id)
                    self._run_futures[key] = future
                    self._run_future_submitted_at[key] = now
                else:
                    active.add(future)
                    self._lane_future_submitted_at[id(future)] = now
            self._set_state(
                active_run_count=len(active_run_ids),
                active_lane_count=active_lane_count,
                free_slots=max(0, max_parallel - len(active_run_ids) - active_lane_count),
                has_ready=has_ready,
                overdue_worker_ids=tuple(dict.fromkeys(overdue)),
            )
        for (_eng, run_id) in overdue_run_keys:
            self._release_overdue_run_agent(client, engagement_id=engagement_id, run_id=run_id)
        # Return the poll snapshot tasks alongside worker summaries so the
        # caller can reuse them for idle graph advance without a second HTTP
        # round-trip (and without cross-poll stale-cache bugs).
        return completed, tasks

    def _finished_engagement_leftover_tasks(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
    ) -> tuple[Any, ...]:
        """Tasks of a finished engagement, fetched at most once per recheck.

        A stopped pool returns before the normal snapshot path, so closing
        leftovers needs its own snapshot.  The latch bounds the cost: one
        lightweight snapshot per finished engagement per recheck interval, and
        none at all once the engagement is latched clean by the caller.
        """

        now = time.monotonic()
        last = self._finished_leftover_swept.get(engagement_id, 0.0)
        if last and now - last < self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL:
            return ()
        self._finished_leftover_swept[engagement_id] = now
        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - hygiene is best-effort per poll.
            return ()
        tasks = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        if not isinstance(tasks, list):
            return ()
        return tuple(item for item in tasks if isinstance(item, dict))

    def _converge_disabled_board(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
    ) -> tuple[Any, ...]:
        """Close the rows a *disabled* pool leaves behind and name what the ledger still owes.

        A disabled pool is not a pause: a pause is a resume waiting to happen, so its rows
        wait, but a disabled pool is the statement that nothing will ever claim this board
        again.  Only a structurally finished engagement used to converge, and an engagement
        whose Host run is merely paused never becomes structurally finished -- so its rows
        stayed open for as long as the project existed.  Measured 2026-09-21: three
        engagements disabled days earlier still carried 27 non-terminal rows between them
        (r7 alone: 6 ready + 1 running + 14 planned, report_writer and evidence judge among
        them) at zero active leases, which the console read as work in flight.

        A row whose lease is active belongs to a worker that is still deciding: it is left
        exactly as it is.  Whoever asks "what of this is actually covered?" reads the ledger,
        not the board, so the rows are closed *and* what the ledger still owes gets the
        platform's own named gap in the same pass.
        """

        leftover_tasks = self._finished_engagement_leftover_tasks(
            client, engagement_id=engagement_id
        )
        if not leftover_tasks:
            return ()
        open_obligations, obligation_note = self._open_obligation_count(client, engagement_id)
        if open_obligations:
            gaps = self._record_unfinished_obligation_gaps(client, engagement_id=engagement_id)
            print(
                f"[daemon] board-convergence {engagement_id}: {gaps} unsettled obligation(s) "
                f"closed with a named gap ({obligation_note or 'open_obligations'})",
                flush=True,
            )
        closed = self._supersede_finished_engagement_lane_tasks(
            client,
            engagement_id=engagement_id,
            tasks=leftover_tasks,
            superseded_by="pool_disabled",
        )
        if closed:
            print(
                f"[daemon] board-convergence {engagement_id}: closed {closed} row(s) left by a "
                "disabled worker pool",
                flush=True,
            )
        return leftover_tasks

    def _in_flight_worker_count(self) -> int:
        """Number of worker futures currently in flight across engagements."""
        with self._pool_lock:
            lanes = sum(
                1
                for futures in self._engagement_futures.values()
                for future in futures
                if not future.done()
            )
            runs = sum(1 for future in self._run_futures.values() if not future.done())
        return lanes + runs

    def _engagement_has_in_flight_worker(self, engagement_id: str) -> bool:
        """Whether this engagement currently owns a live worker future."""

        with self._pool_lock:
            if any(
                key[0] == engagement_id and not future.done()
                for key, future in self._run_futures.items()
            ):
                return True
            return any(
                not future.done()
                for future in self._engagement_futures.get(engagement_id, ())
            )

    def _preclaim_sync_ready_host_run_agents(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        tasks: Any,
        sync_client: Any | None = None,
    ) -> bool | None:
        """Synchronize a ready Host run-agent once without executing graph nodes."""

        if self._engagement_has_in_flight_worker(engagement_id):
            return None
        synced = False
        failed = False
        if sync_client is None:
            sync_client = UrlLibJsonHttpClient(
                self.config.control_plane_url,
                timeout_seconds=self.config.http_timeout_seconds,
                bearer_token=self.config.auth_bearer_token,
            )
        for row in _rows_of(tasks):
            metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
            run_id = str(row.get("host_run_id") or "").strip()
            if (
                not bool(metadata.get("host_stage_run_agent"))
                or str(row.get("status") or "").strip().lower() != "ready"
                or not run_id
            ):
                continue
            key = (engagement_id, run_id)
            if key in self._preclaim_host_synced:
                continue
            self._preclaim_host_synced.add(key)
            try:
                sync_client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/host-runs/{quote(run_id, safe='')}/agent-framework:sync-run-agent",
                    {
                        "actor_id": "embedded_agent_worker",
                        "reason": "sync ready Host run agent before first claim after restart",
                    },
                )
                synced = True
            except Exception as exc:  # noqa: BLE001 - the normal claim path still runs.
                self._preclaim_host_synced.discard(key)
                failed = True
                print(
                    f"[daemon] preclaim-host-sync {engagement_id}/{run_id}: "
                    f"{type(exc).__name__}: {exc}",
                    flush=True,
                )
        return False if failed else (True if synced else None)

    def _advance_circuit_is_open(self, engagement_id: str) -> bool:
        """Whether this engagement's advance is currently held back.

        A graph advance that keeps failing is a load problem, not a transient one: the server
        is still executing the previous advance while the client starts the next, so the
        retries compound.  The break re-arms by itself so a genuinely slow engagement resumes.
        """

        until = self._advance_circuit_until.get(engagement_id, 0.0)
        if not until:
            return False
        if time.monotonic() < until:
            return True
        self._advance_circuit_until.pop(engagement_id, None)
        self._advance_failure_streak.pop(engagement_id, None)
        print(f"[daemon] advance-circuit {engagement_id}: re-armed after the cooldown", flush=True)
        return False

    def _note_advance_failure(self, engagement_id: str, exc: BaseException) -> None:
        streak = self._advance_failure_streak.get(engagement_id, 0) + 1
        self._advance_failure_streak[engagement_id] = streak
        if streak < _ADVANCE_FAILURE_STREAK_BEFORE_CIRCUIT:
            return
        self._advance_circuit_until[engagement_id] = (
            time.monotonic() + _ADVANCE_CIRCUIT_COOLDOWN_SECONDS
        )
        print(
            f"[daemon] advance-circuit {engagement_id}: open after {streak} failed advance(s) "
            f"({type(exc).__name__}); holding advances for "
            f"{int(_ADVANCE_CIRCUIT_COOLDOWN_SECONDS)}s",
            flush=True,
        )

    def _note_advance_success(self, engagement_id: str) -> None:
        self._advance_failure_streak.pop(engagement_id, None)

    def _note_no_progress_when_nothing_can_run(self, engagement_id: str, *, tasks: Any) -> bool:
        """Count one no-progress attempt when the board has nothing left to drive.

        The settle that names a finished run's unresolved obligations waits for a streak of
        no-progress advances.  A finished run spends that time in the slow-cadence wait -- which
        returned *before* the streak -- so the ledger stayed "owed" for half an hour and the
        console kept reading as if work were in flight (measured on the fourth acceptance run,
        2026-09-21).  Scoped hard: only when every row is terminal can the wait stand for "the
        loop had a chance and nothing could move".
        """

        rows = _rows_of(tasks)
        if any(
            str(row.get("status") or "").strip().lower()
            not in {"completed", "failed", "cancelled"}
            for row in rows
        ):
            return False
        self._idle_noop_streak[engagement_id] = self._idle_noop_streak.get(engagement_id, 0) + 1
        return True

    def _record_no_progress_mark(
        self,
        client: Any,
        *,
        engagement_id: str,
        reason: str,
    ) -> None:
        """Write one durable "the loop had a chance and nothing moved" mark.

        The settle needs a count of chances, and the in-memory streak loses that count on
        every restart -- measured on the fourth acceptance run (2026-09-21): five restarts, and
        the ledger still owed 155 obligations.  A recorded mark survives the restart, and the
        console can read it as the reason a finished run took so long to close.
        """

        try:
            client.post_json(
                f"/engagements/{quote(engagement_id, safe='')}/events",
                {
                    "actor_id": "embedded_agent_worker",
                    "event_type": "agent_runtime.daemon_no_progress_advance",
                    "payload": {"reason": reason, "engagement_id": engagement_id},
                },
            )
        except Exception:  # noqa: BLE001 - a failed mark must not break the poll
            return

    def _recorded_no_progress_marks(self, client: Any, *, engagement_id: str) -> int:
        """How many durable no-progress marks this engagement's feed holds (bounded read)."""

        try:
            payload = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/events?max_events=200"
            )
        except Exception:  # noqa: BLE001
            return 0
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list):
            return 0
        return sum(
            1
            for event in events
            if isinstance(event, dict)
            and str(event.get("event_type") or "") == "agent_runtime.daemon_no_progress_advance"
        )

    def _report_advance_cost(
        self,
        engagement_id: str,
        *,
        source: str,
        elapsed_seconds: float,
        response: Any,
    ) -> None:
        """Say what one advance cost, so a slow one is attributable instead of a mystery.

        Measured 2026-09-21: an advance of a live run took 123.8s and another did not finish
        inside 240s, while nobody could say where the time went.  The node count and how many
        tasks the advance materialised separate "the graph did work" from "the graph spun",
        and the wall time is the reading the cadence has to live with.
        """

        nodes = created = 0
        if isinstance(response, dict):
            metrics = response.get("metrics") if isinstance(response.get("metrics"), dict) else {}
            nodes = int(metrics.get("executed_node_count") or metrics.get("node_count") or 0)
            materializations = response.get("host_stage_materializations")
            if isinstance(materializations, (list, tuple)):
                created = sum(
                    len(item.get("created_task_ids") or ())
                    for item in materializations
                    if isinstance(item, dict)
                )
        self._advance_last_cost[engagement_id] = (elapsed_seconds, nodes, created)
        print(
            f"[daemon] advance {engagement_id}: {source} took {elapsed_seconds:.1f}s, "
            f"nodes={nodes}, tasks_created={created}",
            flush=True,
        )

    def _supersede_finished_engagement_lane_tasks(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        tasks: tuple[Any, ...],
        superseded_by: str = "engagement_completed",
    ) -> int:
        """Close every open, unattended task on a structurally finished engagement.

        A completed project can still carry Stage-1 lane tasks that were
        materialised but never claimed.  They are excluded from claiming, yet
        they keep the project's open-task accounting, runtime metrics and
        projections noisy (and made sessions look pausable).

        The first version of this sweep only looked at ``ready``/``planned``,
        which left the *other* unattended statuses behind: r10 finished with a
        ``blocked`` channel-validation subagent task, so the console reported
        "1 open task, 2 blockers" on a run that was over and had no executor for
        it.  A run that reached its terminal state cannot consume any of these
        anymore, so each one is closed with a reason and its blockers preserved
        as metadata (the channel's real state belongs to the ledger/coverage
        readings, not to a permanently open runtime task).

        A task someone is actively executing (``running``/``leased`` or holding a
        lease) is never touched -- that is the only thing that has to survive.
        Closure-family tasks are closed too: on a finished engagement nothing drives
        them (see the note at the closure branch), and leaving them open is what makes
        a finished run look busy.  Cancelling makes the sweep idempotent: the task is
        terminal on the next poll.
        """

        abandonable = {
            "ready",
            "planned",
            "blocked",
            "deferred",
            "queued",
            "waiting_user",
            "waiting_agent",
            "waiting_worker",
        }
        cancelled = 0
        for task in tuple(tasks)[:400]:
            if cancelled >= 60:
                break
            if not isinstance(task, dict):
                continue
            status = str(task.get("status") or "")
            lease = task.get("lease") if isinstance(task.get("lease"), dict) else {}
            lease_status = str(lease.get("status") or "")
            if status not in abandonable:
                # ``running`` normally means "a worker owns this"; the exception
                # is a lease that was explicitly released or expired while the
                # task never reached a verdict -- the worker is gone, so on a
                # finished project nothing will ever move it.  Measured r13
                # (2026-09-16): the attack_correlator task sat ``running`` with a
                # released lease after the run was structurally finished.
                if not (status == "running" and lease_status in {"released", "expired"}):
                    continue
            # Closure tasks (evidence judge / report writer / report recovery) used to be
            # preserved here on the theory that they "can still run".  On an engagement
            # whose run is already terminal nothing drives them: the pool is off and no
            # worker will ever claim them again.  Preserving them is how r21 kept **169**
            # open tasks (154 ready + 10 deferred + 5 blocked, all `retry.report_writer.*`)
            # long after the run ended -- a board that looks busy and an accounting that
            # never settles.  Their unfinished work is recorded in the judgement ledger,
            # the coverage readings and the report/recovery state, so closing the task
            # loses nothing.
            closure_task = _is_closure_task(task)
            if lease_status == "active":
                continue
            task_id = str(task.get("task_id") or "")
            if not task_id:
                continue
            # A host stage node that never left "ready"/"planned" was not part
            # of the route this run took (e.g. the L1-L3 service lane on a
            # web-led Host run).  Saying "cancelled" makes the runtime board read
            # as if work had been started and aborted, so the flag lets the UI
            # say "not used on this route" instead.
            route_excluded = "host_stage." in task_id.lower()
            status = str(task.get("status") or "")
            blockers = [str(item) for item in (task.get("blockers") or []) if str(item).strip()]
            pool_disabled = superseded_by == "pool_disabled"
            if pool_disabled:
                # The reason the reader sees has to be the reason that happened: this board
                # was closed because the pool was switched off, not because the run reached
                # a terminal Host run (it had not -- that is why the rows outlived it).
                if closure_task:
                    summary = (
                        "Closed with the pool: the runtime worker pool for this engagement was "
                        f"disabled while this closure task was {status}.  The work it stood for is "
                        "recorded in the judgement ledger, the coverage readings and the "
                        "report/recovery state."
                    )
                elif blockers:
                    summary = (
                        "Superseded: the runtime worker pool was disabled while this task was "
                        f"{status}. Its {len(blockers)} blocker(s) are preserved as metadata; the "
                        "unfinished work is recorded in the judgement ledger / coverage readings."
                    )
                else:
                    summary = (
                        "Superseded: the runtime worker pool for this engagement was disabled, so "
                        f"nothing drives this task (it was {status})."
                    )
            elif route_excluded:
                # This sweep only sees the row, and a Host stage row is a projection
                # of work the persistent run agent owns: its status does not move when
                # the node executes.  Measured on the fifth acceptance run, two lanes
                # that had executed and concluded their turns were closed with "not
                # used on this route".  Say what this row knows and leave the lane
                # verdict to the Host run's own board, which reads the execution
                # records.
                summary = (
                    f"Closed with the run: this Host stage row was still {status} when the "
                    "Host run reached its terminal state. Whether the lane itself ran is read "
                    "from the Host run's node board."
                )
            elif closure_task:
                summary = (
                    "Closed with the run: the engagement reached its terminal state while this "
                    f"closure task was {status}.  The work it stood for is recorded in the "
                    "judgement ledger, the coverage readings and the report/recovery state."
                )
            elif blockers:
                summary = (
                    "Superseded: the engagement reached a terminal Host run while this task was "
                    f"{status}. Its {len(blockers)} blocker(s) are preserved as metadata; the "
                    "unfinished work is recorded in the judgement ledger / coverage readings."
                )
            else:
                summary = "Superseded: the engagement reached a terminal Host run."
            try:
                client.post_json(
                    (
                        f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                        f"tasks/{quote(task_id, safe='')}:update"
                    ),
                    {
                        "status": "cancelled",
                        "next_action": _close_payload_next_action(),
                        "summary": summary,
                        "actor_id": "embedded_agent_worker",
                        "metadata": {
                            "superseded_by": superseded_by,
                            "route_excluded": route_excluded,
                            "closure_task": closure_task,
                            # Nothing is thrown away: the blockers that made the
                            # task unattended stay readable after it is closed.
                            "preserved_status_before_supersede": status,
                            "preserved_blockers": blockers,
                        },
                    },
                )
                cancelled += 1
            except Exception:  # noqa: BLE001 - hygiene is best-effort per poll
                continue
        return cancelled

    def _dispatch_report_writer_task(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        task: dict[str, Any],
    ) -> None:
        task_id = str(task.get("task_id") or "")
        if not task_id:
            return
        try:
            result = client.post_json(
                f"/engagements/{quote(engagement_id, safe='')}/report-writer:enqueue",
                {
                    "actor_id": "embedded_agent_worker",
                    "reason": "dedicated report-writing stage after Host run completion",
                },
            )
        except Exception as exc:  # noqa: BLE001 - one failure must not break the poll.
            print(
                f"[daemon] report-writer {engagement_id}: {type(exc).__name__}: {exc}",
                flush=True,
            )
            return
        status = str((result or {}).get("status") or "")
        # ``queued`` only means a background writer was launched. Treating it as
        # completion made a deferred/blocked writer disappear from the board
        # while no report body was persisted.
        if status == "queued":
            return
        if status in {"completed", "already_completed"}:
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:update",
                    {
                        "actor_id": "embedded_agent_worker",
                        "status": "completed",
                        "metadata": {
                            "report_writer_completed": True,
                            "report_writer_status": status,
                        },
                    },
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[daemon] report-writer mark-complete {task_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
            return
        if status == "skipped_no_model":
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:update",
                    {
                        "actor_id": "embedded_agent_worker",
                        "status": "blocked",
                        "blockers": ["report_writer_model_unavailable"],
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": status,
                        },
                    },
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[daemon] report-writer mark-blocked {task_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
            return
        else:
            print(f"[daemon] report-writer {engagement_id}: status={status}", flush=True)

    def _process_engagement_once(
        self,
        client: UrlLibJsonHttpClient,
        row: dict[str, Any],
        *,
        global_running_hosts: int,
    ) -> dict[str, Any]:
        """Process one engagement inside a parallel poll wave.

        Returns claimed task ids, per-engagement errors and success flag; the
        caller aggregates them in the main daemon thread."""
        engagement_id = str(row.get("engagement_id") or "").strip()
        claimed: list[str] = []
        errors: list[str] = []
        success = 0
        has_ready = False
        if self._stop.is_set():
            return {
                "claimed_ids": claimed,
                "errors": errors,
                "success": success,
                "has_ready": has_ready,
            }
        self._set_state(active_engagement_id=engagement_id)
        structurally_finished = _row_structurally_finished(row)
        own_running_host_runs = int((row.get("metrics") or {}).get("running_host_run_count") or 0)
        try:
            summaries, poll_tasks = self._run_engagement_workers(
                client,
                engagement_id=engagement_id,
                demo_mode=bool(row.get("demo_mode")),
                global_running_host_runs=global_running_hosts,
                own_running_host_runs=own_running_host_runs,
                structurally_finished=structurally_finished,
                uncached_llm_tokens=int((row.get("metrics") or {}).get("uncached_llm_tokens") or 0),
                estimated_cost_usd=float((row.get("metrics") or {}).get("estimated_cost_usd") or 0.0),
                tool_call_count=int((row.get("metrics") or {}).get("tool_call_count") or 0),
                # The switch the list carried for this project; ``None`` falls back to the
                # per-project endpoint so an older control plane still works.
                pool_policy=row.get("worker_pool"),
                current_phase=str(row.get("current_phase") or ""),
                latest_graph_run_status=str(
                    (row.get("metrics") or {}).get("latest_graph_run_status") or ""
                ),
            )
            if any(
                int(getattr(item, "completed_count", 0) or 0) > 0
                or int(getattr(item, "failed_count", 0) or 0) > 0
                for item in summaries
            ):
                self._last_worker_completion_at[engagement_id] = time.monotonic()
            claim_task_rows = tuple(
                task
                for task in _rows_of(poll_tasks)
                if not structurally_finished or _is_closure_task(task)
            )
            has_ready = any(_is_real_ready_task(task) for task in claim_task_rows)
            self._release_progress_stalled_tasks(client, engagement_id=engagement_id)
            self._watch_unclaimed_ready_tasks(
                client, engagement_id=engagement_id, tasks=poll_tasks
            )
            self._watch_undrivable_closure_tasks(
                client, engagement_id=engagement_id, tasks=poll_tasks
            )
            if structurally_finished:
                # A structurally finished project is never auto-advanced.  It
                # may still dispatch report_writer (idempotent fallback) and
                # reap stale leases, but it must not claim leftover workers or
                # re-run LangGraph.  Once the runtime snapshot is cleanly
                # terminal, latch it so later polls skip the whole worker loop
                # for a long interval.
                #
                # One exception, and it is the ledger's: "structurally finished" is a
                # statement about the runtime snapshot, not about the work.  When the
                # obligation ledger still owes conclusions, the graph is the only driver
                # that can open their prove/verify work, so retiring the pool there leaves
                # them with nobody to work them (see ``_engagement_may_retire``).
                ledger_owes_work = self._ledger_owes_work(client, engagement_id)
                retired = self._engagement_may_retire(
                    structurally_finished=True, ledger_owes_work=ledger_owes_work
                )
                clean = _runtime_tasks_cleanly_terminal(poll_tasks)
                if clean and retired:
                    self._finished_engagements[engagement_id] = time.monotonic()
                    self._idle_streak[engagement_id] = 0
                # Only a pool that would drive needs settling.  A pool that is already off has
                # had its board converged (the disabled-pool branch in
                # ``_run_engagement_workers``) and its ledger gaps named there, so evaluating
                # the settle anyway decided nothing and printed "the pool keeps driving" for a
                # pool that was off -- once per engagement, every poll, for as long as the
                # project existed (measured 2026-09-21).
                pool_state = self._last_pool_policy.get(engagement_id)
                pool_will_drive = (
                    bool(pool_state[0]) and not bool(pool_state[1]) if pool_state else False
                )
                # The settle carries its own guards (no real ready task, no
                # pending report writer); gating it on `clean` as well meant a
                # finished run whose only leftovers were closure tasks never
                # retired its pool -- r15 (2026-09-16) ended with enabled=True and
                # needed a manual stop, exactly the r8/r9 complaint this exists
                # for.  Leaving it inside `if clean` also made the "the pool
                # disables itself once the run reaches a terminal state" message
                # the pool prints untrue for that shape.
                if pool_will_drive:
                    self._settle_completed_engagement_pool(
                        client, engagement_id=engagement_id, tasks=poll_tasks
                    )
                self._reopen_settled_engagement_for_new_work(
                    client, engagement_id=engagement_id, tasks=poll_tasks
                )
                self._engagement_poll_interval[engagement_id] = (
                    self._FINISHED_ENGAGEMENT_RECHECK_INTERVAL
                    if clean and retired
                    else self._ENGAGEMENT_IDLE_POLL_INTERVAL
                )
            else:
                retired = False
                had_work = self._engagement_has_active_work(engagement_id, poll_tasks)
                phase = str(row.get("current_phase") or "")
                if had_work or phase in _ACTIVE_PHASES:
                    # Active work (or an active stage) keeps the fast poll
                    # cadence; idle projects back off so finished/quiet
                    # engagements stop eating daemon snapshots every 10s.
                    self._idle_streak[engagement_id] = 0
                    self._engagement_poll_interval[engagement_id] = self.config.poll_interval_seconds
                else:
                    self._engagement_poll_interval[engagement_id] = self._escalated_idle_interval(engagement_id)
            self._set_state(
                claimed_count=self._state_value("claimed_count") + sum(item.claimed_count for item in summaries),
                completed_count=self._state_value("completed_count") + sum(item.completed_count for item in summaries),
                failed_count=self._state_value("failed_count") + sum(item.failed_count for item in summaries),
            )
            with self._graph_advance_lock:
                # A run the ledger still owes obligations cannot retire, so it keeps being
                # driven: the graph is what opens the prove/verify work for them.
                #
                # A pool that is off or paused is the operator's (or the budget gate's)
                # statement that nothing should be driven, so the advance waits for it.  The
                # closure and convergence work above still runs for a stopped pool; only
                # driving stops.
                #
                # The reading is the policy ``_run_engagement_workers`` fetched in this poll
                # (it records it before any of its own early returns), so this is never the
                # stale copy that ``_continue_idle_global_graph`` compares against a 60s TTL.
                # Read it *here*: before that call the entry may not exist yet, which would
                # silently stop the first poll of every engagement from advancing.
                pool_state = self._last_pool_policy.get(engagement_id)
                pool_will_drive = (
                    bool(pool_state[0]) and not bool(pool_state[1]) if pool_state else False
                )
                if self._engagement_has_in_flight_worker(engagement_id):
                    # The worker owns the current Host node. Advancing the
                    # graph in the same poll made both sides rebuild context
                    # and tool catalogs concurrently, duplicating model work.
                    pass
                elif not retired and pool_will_drive:
                    # Reuse the poll client so graph continuation goes through
                    # the same configured HTTP boundary (and is testable with a
                    # fake client). A separate client here previously bypassed
                    # injected fakes and also duplicated timeout/retry setup.
                    advance_client = client
                    for summary in summaries:
                        self._continue_authoritative_graphs(advance_client, engagement_id=engagement_id, tasks=summary.tasks)
                    self._continue_idle_host_graph(advance_client, engagement_id=engagement_id)
                    # ``poll_tasks`` was read before continuation.  A
                    # continuation can create the Host run-agent (and terminal
                    # report recovery), so running the idle-global driver from
                    # that stale board in the same poll duplicates the graph
                    # advance and can hold the daemon for minutes while a real
                    # Host task waits ready (r32/r33).  The next poll always
                    # takes a fresh snapshot; leave idle advance to that poll.
                    if not summaries and own_running_host_runs == 0:
                        self._continue_idle_global_graph(
                            advance_client,
                            engagement_id=engagement_id,
                            tasks=poll_tasks,
                            phase=str(row.get("current_phase") or ""),
                            latest_graph_run_status=str(
                                (row.get("metrics") or {}).get("latest_graph_run_status") or ""
                            ),
                        )
            for summary in summaries:
                for task in getattr(summary, "tasks", ()) or ():
                    task_id = str(getattr(task, "task_id", "") or "")
                    if task_id:
                        claimed.append(task_id)
            success = 1
        except Exception as exc:  # noqa: BLE001 - isolate one broken engagement from the global daemon.
            detail = f"{engagement_id}: {type(exc).__name__}: {exc}"[:1200]
            errors.append(detail)
            self._set_state(
                engagement_error_count=self._state_value("engagement_error_count") + 1,
                last_failed_engagement_id=engagement_id,
                last_error_at=utc_now_iso(),
                last_error=detail,
            )
        return {
            "claimed_ids": claimed,
            "errors": errors,
            "success": success,
            "has_ready": has_ready,
        }

    def _release_overdue_run_agent(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        run_id: str,
    ) -> None:
        # Watchdog reclaim: find the persistent run-agent task for this run
        # and release its lease back to ready so the next poll re-claims it.
        # The dropped future's late writes are rejected by the control plane
        # because the lease is no longer active.
        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - watchdog release is best-effort.
            return
        rows = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        run_agent = next(
            (
                row
                for row in rows
                if isinstance(row, dict)
                and str(row.get("host_run_id") or "") == run_id
                and bool((row.get("metadata") or {}).get("host_stage_run_agent"))
            ),
            None,
        )
        if run_agent is None:
            return
        task_id = str(run_agent.get("task_id") or "")
        lease = run_agent.get("lease") if isinstance(run_agent.get("lease"), dict) else {}
        lease_id = str(lease.get("lease_id") or "")
        try:
            client.post_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:release",
                {
                    "lease_id": lease_id,
                    "status": "ready",
                    "actor_id": "embedded_agent_worker",
                    "reason": "daemon watchdog reclaimed a run-agent lease that exceeded the wall-clock ceiling",
                    "metadata": {"watchdog_reclaimed": True, "overdue_run_id": run_id},
                },
            )
        except Exception:  # noqa: BLE001 - next poll's reap/sweep also handles stale leases.
            return

    def _engagement_is_autonomous_mode(self, client: UrlLibJsonHttpClient, engagement_id: str) -> bool:
        """True when nobody is expected to act on an operator-facing card.

        In an open/autonomous engagement the operator is not watching, so a task
        that exhausted its automatic repair retries must be *contained* (closed
        with an explicit unresolved reason so the graph advances) instead of
        being parked as a "failure attribution / repair" card nobody will click.
        Gated modes keep the card: there a human decision really is required.
        """

        cache = getattr(self, "_engagement_risk_mode_cache", None)
        if cache is None:
            cache = {}
            self._engagement_risk_mode_cache = cache
        now = time.monotonic()
        cached = cache.get(engagement_id)
        if cached is not None and now - cached[1] < 300.0:
            return bool(cached[0])
        risk_mode = ""
        try:
            payload = client.get_json("/engagements")
            for row in payload.get("engagements") or ():
                if str(row.get("engagement_id") or "") == engagement_id:
                    risk_mode = str((row.get("scope_snapshot") or {}).get("risk_mode") or "").strip().lower()
                    break
        except Exception:  # noqa: BLE001 - a lookup failure must not change behaviour
            risk_mode = ""
        is_open = risk_mode in {"open_mode", "lab_expansive"}
        cache[engagement_id] = (is_open, now)
        return is_open

    def _auto_retry_repairable_tasks(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> None:
        """Automatically retry repairable deferred/failed tasks.

        A deferred/failed task whose repair path is internal (structured-output
        contract retry, evidence gap, transient tooling) must not wait for a
        human to click retry.  The daemon creates a bounded retry successor the
        same way an operator "continue" would, capped at three automatic
        attempts.  Operator gates (pause, mode-change request, agent message)
        are never retried automatically.
        """

        rows = [item for item in tasks if isinstance(item, dict)] if isinstance(tasks, (list, tuple)) else []
        if not rows:
            return
        retry_eligible = (
            "deferred",
            "failed",
        )
        # A ``blocked`` task is retried only in autonomous modes: nobody is
        # watching, so a blocker that is neither an operator gate nor a budget
        # stop is by definition a system-repairable gap.  Leaving it parked is
        # what produced an operator-facing repair card on the r10 acceptance run
        # for a subagent lane whose only real problem was a missing tool gate.
        autonomous_mode: list[bool | None] = [None]

        def _autonomous() -> bool:
            if autonomous_mode[0] is None:
                autonomous_mode[0] = self._engagement_is_autonomous_mode(client, engagement_id)
            return bool(autonomous_mode[0])

        finalized_roots: set[str] = set()
        for task in rows:
            status = str(task.get("status") or "").strip().lower()
            if status == "blocked":
                if not _autonomous():
                    continue
            elif status not in retry_eligible:
                continue
            task_id = str(task.get("task_id") or "").strip()
            if not task_id:
                continue
            metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            if (
                str(metadata.get("source") or "").strip().lower()
                == "derived_projection"
                or str(metadata.get("execution_owner") or "").strip().lower()
                == "projection_only"
            ):
                # Projection rows are read models.  Retrying them minted a new
                # successor of a row no worker can ever execute (r32 produced
                # four supervisor retries in under a minute after a Host
                # failure), and those retries looked like live backlog forever.
                continue
            # A persistent run-agent is a durable identity, not a generic
            # worker row. Minting a retry successor creates a second runnable
            # identity for the same logical node; the claim path then has to
            # guess which row owns execution and the successor starts with a
            # cold provider cache. The worker already performs in-place
            # contract retries, and the graph re-arms this same task after
            # repair/reflection. Do not branch it here.
            if is_persistent_run_agent(task):
                continue
            if metadata.get("host_stage_node") or task_id.startswith("host_stage."):
                # Per-node Host rows are visibility projections behind the one
                # persistent run-agent.  Branching one creates a second runnable
                # identity for the same graph node (observed live as a ready
                # retry task beside the leased run-agent).
                continue
            blockers = tuple(
                str(item).strip().lower()
                for item in (*task.get("blockers", ()), *metadata.get("blockers", ()))
                if str(item).strip()
            )
            # A worker_stopped deferral is a restart artifact, not a task
            # failure.  Promote it back to ready so the next poll claims it
            # again; this does not consume a retry slot.
            if _worker_stopped_deferral(task):
                try:
                    client.post_json(
                        f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:update",
                        {
                            "actor_id": "embedded_agent_worker",
                            "status": "ready",
                            "summary": "Worker stopped while the task was leased; promoting the deferred task back to ready for a fresh claim.",
                            "clear_blockers": True,
                            "metadata": {"worker_stopped_promoted_to_ready": True},
                        },
                    )
                except Exception:  # noqa: BLE001 - one promotion failure must not break the poll.
                    pass
                continue
            attempt = safe_int(task.get("attempt"), default=1)
            chain = _retry_chain_rows(rows, task_id)
            chain_max_attempt = max(
                (safe_int(item.get("attempt"), default=1) for item in chain),
                default=attempt,
            )
            if chain_max_attempt >= 4:
                # The retry budget is exhausted for the whole chain.  Marking
                # every deferred/failed member as failed (terminal) stops the
                # daemon from spawning an unbounded successor loop and lets
                # the graph handler advance with the terminal outcome.
                if not _chain_has_active_member(chain):
                    root_id = _retry_root_id(rows, task_id)
                    if root_id in finalized_roots:
                        continue
                    finalized_roots.add(root_id)
                    for item in chain:
                        item_status = str(item.get("status") or "").strip().lower()
                        # Only parked (deferred) members need a terminal write;
                        # already-failed members are terminal and would only
                        # create noisy no-op updates on every poll.
                        if item_status != "deferred":
                            continue
                        try:
                            autonomous = self._engagement_is_autonomous_mode(client, engagement_id)
                            body: dict[str, Any] = {
                                "actor_id": "embedded_agent_worker",
                                "status": "failed",
                                "summary": "Automatic retry budget exhausted; task finalized as failed so the graph can proceed.",
                                "blockers": ["automatic_retries_exhausted"],
                                "metadata": {"automatic_retries_exhausted": True},
                            }
                            if autonomous:
                                # Nobody is watching: close the channel as
                                # unresolved (auditable) rather than parking an
                                # operator-facing repair card that no one will
                                # act on.  The reason travels in the summary and
                                # in metadata, so it is not a silent pass.
                                body = {
                                    "actor_id": "embedded_agent_worker",
                                    "status": "completed",
                                    "summary": (
                                        "Automatic retry budget exhausted; channel closed as unresolved "
                                        "(open mode: no operator action is expected). Trigger: automatic_retries_exhausted."
                                    ),
                                    "clear_blockers": True,
                                    "metadata": {
                                        "automatic_retries_exhausted": True,
                                        "contained_as_unresolved": True,
                                    },
                                }
                            client.post_json(
                                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(str(item.get('task_id') or ''), safe='')}:update",
                                body,
                            )
                        except Exception:  # noqa: BLE001 - one finalization failure must not break the poll.
                            continue
                continue
            repair_actions = tuple(
                str(item).strip()
                for item in metadata.get("repair_actions", ())
                if str(item).strip()
            )
            operator_gated = any(
                marker in blockers
                for marker in (
                    "operator_pause",
                    "mode_change_request_pending",
                    "agent_message",
                    "agent_stopped",
                    "waiting_user",
                )
            )
            failure_category = str(metadata.get("failure_category") or "").strip().lower()
            worker_kind = str(
                task.get("worker_kind")
                or task.get("agent_role")
                or ""
            ).strip().lower()
            report_semantic_block = worker_kind == "report_writer" and (
                failure_category
                in {
                    "coverage_empty",
                    "completion_invariant_not_met",
                    "model_channel_without_identity",
                }
                or bool(
                    {
                        "coverage_empty",
                        "completion_invariant_not_met",
                        "model_channel_without_identity",
                    }.intersection(blockers)
                )
            )
            explicitly_non_retryable = metadata.get("retryable") is False
            # 2.3: budget exhaustion is a hard stop, never an auto-retry.  A
            # subagent that spent its turn/token/wall-clock/TTL budget must
            # fail with a structured report to the parent; re-running it would
            # only burn more budget and hide the resource problem.  Blockers
            # are checked in addition to failure_category because several
            # budget branches carry the blocker without a category field.
            non_retryable_blocker = any(
                marker in blockers
                for marker in (
                    "llm_token_budget_exhausted",
                    "tool_wall_clock_exceeded",
                    "tool_call_budget_exceeded",
                    "subagent_ttl_exceeded",
                    "max_turns_reached",
                    "task_wall_clock",
                )
            )
            non_retryable_failure = failure_category in {
                "operator_gate",
                "human_gate",
                "gave_up_without_plan",
                "max_turns_reached",
                "task_wall_clock",
                "tool_wall_clock_exceeded",
                "token_budget_exhausted",
                "tool_budget_exhausted",
                "tool_call_budget_exceeded",
                "subagent_budget_exhausted",
            }
            if (
                operator_gated
                or non_retryable_failure
                or non_retryable_blocker
                or report_semantic_block
                or explicitly_non_retryable
            ):
                continue
            # Never stack retry generations: a source task may have at most
            # one non-terminal descendant. Counting only ready/running allowed
            # a deferred descendant (which was not ready/running) to be
            # ignored, so the daemon created a new successor every poll and a
            # single failing node ballooned into 20+ retry tasks. Deferred and
            # failed descendants also block a new creation; the worker's
            # in-place contract retry handles recoverable failures, and this
            # daemon retry is the one-shot fallback.
            active_successor = any(
                isinstance(item, dict)
                and str(item.get("source_task_id") or "") == task_id
                and str(item.get("status") or "").strip().lower() not in {"cancelled", "completed"}
                for item in rows
            )
            if active_successor:
                continue
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:retry",
                    {
                        "actor_id": "embedded_agent_worker",
                        "branch_mode": "retry",
                        "status": "ready",
                        "reason": "Automatic repair retry for a repairable runtime task.",
                        "metadata": {
                            "automatic_retry": True,
                            "retry_count": attempt,
                            "repair_actions": list(repair_actions),
                            "source_status": status,
                        },
                    },
                )
            except Exception:  # noqa: BLE001 - one retry failure must not break the poll.
                continue

    def _run_single_worker(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        runner_index: int,
        max_tasks: int,
        max_parallel: int,
        max_turns: int,
        max_total_turns: int,
        host_run_id: str | None = None,
        worker_kinds: tuple[str, ...] = (),
        force_single_task: bool = False,
        demo_mode: bool = False,
    ) -> Any:
        try:
            # The poll client intentionally has a short timeout.  A model/tool
            # turn must use the runner's own long-budget client; sharing the
            # poll client made a healthy final commit time out at 30 seconds
            # and leave its lease active.
            return run_agent_worker_runner(
                AgentWorkerRunnerConfig(
                    control_plane_url=self.config.control_plane_url,
                    engagement_id=engagement_id,
                    actor_id="embedded_agent_worker",
                    runner_id=f"{self.config.runner_id}:w{runner_index}",
                    config_path=self.config.config_path,
                    tools_path=self.config.tools_path,
                    mcp_servers_path=self.config.mcp_servers_path,
                    model_secret_path=self.config.model_secret_path,
                    # In parallel mode each thread claims exactly one task per pass
                    # so no single worker drains the ready queue.  Serial mode keeps
                    # the historical batch cap.  Run workers are always single-task:
                    # the daemon re-submits one per poll, keeping each host run serial.
                    max_tasks=(
                        1
                        if force_single_task
                        else (1 if runner_index > 0 or max_parallel > 1 else max_tasks)
                    ),
                    host_run_id=host_run_id,
                    worker_kinds=worker_kinds,
                    max_turns_per_task=max_turns,
                    max_total_turns_per_task=max_total_turns,
                    max_task_wall_clock_seconds=self.config.max_task_wall_clock_seconds,
                    interval_seconds=0.0,
                    execute_tools=False if demo_mode else self.config.execute_tools,
                    dry_run_llm=demo_mode,
                    allow_model_dry_run_fallback=demo_mode,
                    recorded_llm_path=self.config.recorded_llm_path if demo_mode else "",
                    recorded_llm_strict=False if demo_mode else True,
                    # Planned Host nodes are visible on the runtime board,
                    # but only the graph-released `ready` node is eligible
                    # for the production worker.
                    include_planned=False,
                    # The embedded daemon already exposes its live state
                    # through /system/status.  Emitting runner lifecycle
                    # events for every bounded empty poll produced two
                    # durable heartbeats per poll and drowned the product
                    # event stream. External long-lived workers keep their
                    # own heartbeats; the in-process scheduler does not.
                    heartbeat_enabled=False,
                    persistent_runner=True,
                    http_timeout_seconds=self.config.http_timeout_seconds,
                    # A timed-out HTTP request may still be running in the
                    # server thread. The execution-envelope endpoint now
                    # owns bounded degradation and single-flight reuse, so
                    # retrying one transient client timeout is cheap and
                    # prevents a healthy task from falling into a repair
                    # gate merely because the HTTP response raced the
                    # server-side work.
                    max_context_assembly_retries=1,
                    reason="embedded product Agent worker daemon",
                ),
                stop_requested=self._stop.is_set,
            )
        except Exception as exc:  # noqa: BLE001 - worker failures must be visible.
            import traceback

            traceback.print_exc(file=sys.stderr)
            raise AgentWorkerExecutionError(
                stage="daemon_worker",
                cause=exc,
                trace=_TaskExecutionTrace(stage="daemon_worker"),
            ) from exc

    def _engagement_has_active_work(self, engagement_id: str, tasks: Any) -> bool:
        """True when the engagement still has claimable/running tasks or live
        worker futures; used by the poll partition to choose the cadence."""
        rows = _rows_of(tasks)
        if any(_is_real_ready_task(item) or str(item.get("status") or "").lower() == "running" for item in rows):
            return True
        with self._pool_lock:
            for (eng, _run_id), future in self._run_futures.items():
                if eng == engagement_id and not future.done():
                    return True
            active = self._engagement_futures.get(engagement_id, set())
            if any(not future.done() for future in active):
                return True
        return False

    def _continue_authoritative_graphs(self, client: UrlLibJsonHttpClient, *, engagement_id: str, tasks: tuple[Any, ...]) -> None:
        if not tasks:
            return

        # ``host_run_id`` is a target binding, not a graph-owner marker.  The
        # global Evidence Judge and Skill Distiller are deliberately bound to
        # a Host run too, while only tasks carrying ``host_stage_node`` belong
        # to the Host subgraph.  Classifying by the run id made those global
        # tasks advance the Host graph and left the main graph stale.
        runtime = client.get_json(
            f"/engagements/{quote(engagement_id, safe='')}/agent-runtime"
        )
        runtime_tasks = runtime.get("tasks") if isinstance(runtime, dict) else []
        task_rows = {
            str(item.get("task_id") or ""): item
            for item in runtime_tasks
            if isinstance(item, dict) and str(item.get("task_id") or "")
        } if isinstance(runtime_tasks, list) else {}

        completed_rows = tuple(
            task_rows.get(str(getattr(task, "task_id", "") or ""), {})
            for task in tasks
        )
        host_run_ids = {
            str(row.get("host_run_id") or "")
            for row in completed_rows
            if _is_host_graph_runtime_task(row) and str(row.get("host_run_id") or "")
        }
        completed_host_graph = False
        for run_id in sorted(host_run_ids):
            # A single graph continuation can consume the just-reported node
            # without releasing its successor (e.g. a human-gate node that
            # resolves to open_mode). Keep advancing until the coordinator
            # stops releasing new nodes so one worker report cannot leave the
            # run parked at a ready successor that nobody materialized.
            for _ in range(3):
                try:
                    host_graph = _post_graph_run(
                        client,
                        f"/engagements/{quote(engagement_id, safe='')}/host-runs/{quote(run_id, safe='')}/agent-framework:run",
                        {
                            "actor_id": "embedded_agent_worker",
                            # Consume the just-reported node and let LangGraph release
                            # exactly one successor for the next worker tick.
                            "max_nodes": 2,
                            "require_langgraph": True,
                            "start_node": "auto",
                            "include_completed": False,
                            "include_terminal_nodes": True,
                            "approved_gate_ids": [],
                            "reason": "continue Host LangGraph after production LLM tool-loop result",
                        },
                        timeout_seconds=self.config.graph_advance_timeout_seconds,
                    )
                except Exception as exc:  # noqa: BLE001 - one Host advance must not abort the whole poll.
                    self._note_advance_failure(engagement_id, exc)
                    print(
                        f"[daemon] continue-host {engagement_id}/{run_id}: "
                        f"{type(exc).__name__}: {exc}",
                        flush=True,
                    )
                    break
                completed_host_graph = completed_host_graph or str(host_graph.get("status") or "") == "completed"
                executed_count = int((host_graph.get("metrics") or {}).get("executed_node_count") or 0)
                # A node that dispatched work to a run agent has nothing more to
                # consume on this pass: advancing again re-enters the same node,
                # re-dispatches the same work, and burns three graph advances per
                # worker report (measured on eng_phase1b_turn12_20261025:
                # web_attack_channel_review entered 3x in 17 seconds).
                if executed_count <= 0 or str(host_graph.get("status") or "") == "waiting_worker":
                    break

        completed_global_task = any(_is_global_graph_runtime_task(row) for row in completed_rows)
        # One graph continuation represents a completed worker generation,
        # not an individual worker report.  Wait until every global task in
        # the current generation is terminal before asking LangGraph to
        # refresh facts and materialize the next generation.  Previously each
        # single Stage 1 result replayed the whole graph, recreated work for a
        # partially updated asset set, and flooded the event stream.
        global_generation_pending = any(
            _is_global_graph_runtime_task(row)
            and str(row.get("status") or "").strip().lower()
            # A deferred task awaits operator/human resolution; the graph
            # must stay parked at the owning node instead of advancing to the
            # next generation (AC-G25).
            not in {"completed", "failed", "cancelled", "blocked"}
            for row in task_rows.values()
        )
        if (completed_global_task and not global_generation_pending) or completed_host_graph:
            if self._advance_circuit_is_open(engagement_id):
                return
            if self._graph_advance_in_flight(engagement_id):
                # Another driver is already advancing this ledger; a second call would
                # work the same obligations twice and time out.
                print(
                    f"[daemon] continue {engagement_id}: an advance is already running",
                    flush=True,
                )
                return
            self._note_graph_advance_started(engagement_id)
            try:
                advance_started = time.monotonic()
                advance_response = _post_graph_run(
                    client,
                    f"/engagements/{quote(engagement_id, safe='')}/agent-framework/graph:run",
                    {
                        "actor_id": "embedded_agent_worker",
                        "max_nodes": _GRAPH_ADVANCE_MAX_NODES,
                        "require_langgraph": True,
                        "handler_mode": "production_plan",
                        "reason": "continue authoritative LangGraph after production LLM tool-loop result",
                    },
                    timeout_seconds=self.config.graph_advance_timeout_seconds,
                )
                self._note_advance_success(engagement_id)
                self._report_advance_cost(
                    engagement_id,
                    source="continuation",
                    elapsed_seconds=time.monotonic() - advance_started,
                    response=advance_response,
                )
            except Exception as exc:  # noqa: BLE001 - recorded, then handled by the caller
                self._note_advance_failure(engagement_id, exc)
                raise
            finally:
                self._note_graph_advance_finished(engagement_id)

    def _release_progress_stalled_tasks(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        stale_seconds: float = 900.0,
    ) -> None:
        """Watchdog: release running tasks whose own state stopped advancing.

        A hung LLM stream keeps renewing the lease heartbeat (so expiry-based
        reaping never fires) but task.updated_at stays frozen. If a running
        task has not advanced for the watchdog window, release its lease so
        the worker pool re-claims and resumes from the last checkpoint.
        """
        now_mono = time.monotonic()
        last = self._last_progress_watchdog_at.get(engagement_id, 0.0)
        if now_mono - last < 60.0:
            return
        self._last_progress_watchdog_at[engagement_id] = now_mono
        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - best-effort watchdog
            return
        if not isinstance(snapshot, dict):
            return
        now = _current_utc_time()
        for task in snapshot.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            if str(task.get("status") or "") != "running":
                continue
            lease = task.get("lease") or {}
            updated_raw = str(task.get("updated_at") or "")
            try:
                updated = datetime.fromisoformat(updated_raw.replace("Z", "+00:00"))
            except Exception:  # noqa: BLE001 - unparseable timestamps are ignored
                continue
            age = (now - updated).total_seconds()
            # A running task without a lease is a zombie (worker died before
            # attaching a durable lease); release it after a shorter window.
            zombie = not lease
            if (zombie and age <= 300.0) or (not zombie and age <= stale_seconds):
                continue
            task_id = str(task.get("task_id") or "")
            if not task_id:
                continue
            print(
                f"[daemon] release progress-stalled task {task_id} (updated {age:.0f}s ago)",
                flush=True,
            )
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:release",
                    {
                        "actor_id": "embedded_agent_worker",
                        "reason": "no task progress for watchdog window",
                    },
                )
            except Exception as exc:  # noqa: BLE001 - one release failure is isolated
                print(
                    f"[daemon] progress-stalled release failed {task_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )

    def _continue_idle_host_graph(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
    ) -> None:
        """Recover a parked Host LangGraph run (real-test finding).

        The normal host advance runs only when a worker report is reaped in
        the same poll.  If a run-agent completion lands without being reaped
        (process restart between claim and report, report path that skipped the
        summary), the Host subgraph stays parked at the completed node while
        the global idle-advance loops the product graph forever.  This closes
        that window: when a run agent is terminal, its lease is released, and
        no Host graph task is active, ask the Host run to consume the node and
        release its successor.  Debounced per run and latched when the run is
        genuinely terminal so a finished run is not re-advanced every poll.
        """
        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - best-effort
            return
        rows = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        if not isinstance(rows, list):
            return
        terminal = {"completed", "failed", "cancelled"}
        now = time.monotonic()
        # run_agent_updated is an epoch timestamp; comparing it against
        # monotonic time was always negative, so "completed long ago" never
        # matched and finished runs were re-advanced on every poll cycle.
        now_wall = time.time()
        run_ids = {
            str(row.get("host_run_id") or "")
            for row in rows
            if isinstance(row, dict)
            and bool((row.get("metadata") or {}).get("host_stage_run_agent"))
            and not bool((row.get("metadata") or {}).get("host_target_loop"))
            and str(row.get("status") or "").strip().lower() in terminal
            and str(row.get("host_run_id") or "").strip()
        }
        if run_ids:
            terminal_run_ids = self._terminal_host_run_ids(
                client,
                engagement_id=engagement_id,
                tasks=rows,
            )
            if terminal_run_ids:
                # A terminal Host run is not "parked": its remaining runtime
                # rows are historical projections.  Advancing it rebuilt the
                # full framework state only to replay a consumed terminal
                # node, which caused idle CPU work and RSS growth.
                self._host_run_terminal_latched.update(
                    run_ids.intersection(terminal_run_ids)
                )
                run_ids.difference_update(terminal_run_ids)
        for run_id in sorted(run_ids):
            if not run_id:
                continue
            if run_id in self._host_run_terminal_latched:
                continue
            # A run agent that completed long ago with no successor is a
            # finished run, not a parked one; do not keep re-advancing it.
            run_agent_updated = max(
                (
                    _rows_latest_activity([row])
                    for row in rows
                    if isinstance(row, dict)
                    and str(row.get("host_run_id") or "") == run_id
                    and bool((row.get("metadata") or {}).get("host_stage_run_agent"))
                ),
                default=0.0,
            )
            # ...but "long ago" is not the test: the Host stage's own node board decides
            # whether anything is left.  A run whose spine is still planned/ready is not
            # finished, however long its last run agent has been quiet.  Measured on the
            # fourth acceptance run (2026-09-21): the subgraph was parked by a projection row
            # for 15+ minutes, and by then this age rule had also started skipping it -- so
            # the daemon could not recover a run that was still waiting on 12 nodes, and only
            # an operator call moved it.
            pending_nodes = [
                row
                for row in rows
                if isinstance(row, dict)
                and str(row.get("host_run_id") or "") == run_id
                and bool((row.get("metadata") or {}).get("host_stage_node"))
                and str(row.get("status") or "").strip().lower()
                not in {"completed", "cancelled", "failed"}
            ]
            if run_agent_updated and now_wall - run_agent_updated > 900.0 and not pending_nodes:
                continue
            if run_agent_updated and now_wall - run_agent_updated > 900.0 and pending_nodes:
                print(
                    f"[daemon] idle-host-advance {engagement_id}/{run_id}: the last run agent "
                    f"reported {int(now_wall - run_agent_updated)}s ago but "
                    f"{len(pending_nodes)} node(s) are still open; advancing anyway",
                    flush=True,
                )
            active = any(
                isinstance(row, dict)
                and str(row.get("host_run_id") or "") == run_id
                and _is_host_graph_runtime_task(row)
                # Only *real* work counts.  A node row is a projection of the host-stage
                # framework state and nothing ever claims it, so counting it as active parks
                # the subgraph forever: measured 2026-09-21 on the fourth acceptance run, the
                # parked `host_context_bootstrap` projection sat `ready` while its run agent
                # was `completed`, this test stayed true, and every global advance cost 3-4
                # minutes and materialised nothing (tasks_created=0) -- the same lesson
                # ``_kick_off_unstarted_pool_graph`` already carries for the derived
                # supervisor row.
                and not _is_projection_row(row)
                and str(row.get("status") or "").strip().lower() in {"ready", "running", "waiting_user"}
                for row in rows
            )
            if active:
                continue
            if now - self._last_idle_host_terminal_at.get(run_id, 0.0) < 600.0:
                continue
            if now - self._last_idle_host_advance_at.get(run_id, 0.0) < 20.0:
                continue
            self._last_idle_host_advance_at[run_id] = now
            # One node per poll: consume the parked completed node and release
            # exactly one successor, which the next poll claims as a normal
            # run-agent.  Advancing further here would execute the successor
            # without its LLM run agent.
            try:
                host_graph = _post_graph_run(
                    client,
                    f"/engagements/{quote(engagement_id, safe='')}/host-runs/{quote(run_id, safe='')}/agent-framework:run",
                    {
                        "actor_id": "embedded_agent_worker",
                        "max_nodes": 2,
                        "require_langgraph": True,
                        "start_node": "auto",
                        "include_completed": False,
                        "include_terminal_nodes": True,
                        "approved_gate_ids": [],
                        "reason": "recover parked Host LangGraph after run-agent completion",
                    },
                    timeout_seconds=self.config.graph_advance_timeout_seconds,
                )
            except Exception as exc:  # noqa: BLE001 - best-effort
                print(
                    f"[daemon] idle-host-advance {engagement_id}/{run_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
                continue
            metrics = host_graph.get("metrics") if isinstance(host_graph, dict) else None
            executed = int((metrics or {}).get("executed_node_count") or 0) if isinstance(metrics, dict) else 0
            if executed <= 0 and str(host_graph.get("status") or "") == "completed":
                self._last_idle_host_terminal_at[run_id] = now
                # The run graph is genuinely terminal: latch for the daemon
                # lifetime so a finished run is never re-advanced again.
                self._host_run_terminal_latched.add(run_id)

    def _kick_off_unstarted_pool_graph(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        rows: Any,
        phase: str = "",
        latest_graph_run_status: str = "",
    ) -> None:
        """Start the authoritative graph for a pool that was enabled but never ran.

        Enabling the worker pool is the operator's "go".  Before this the run
        only started from ``operator-intake:commit`` with
        ``run_initial_discovery=True`` -- a flag whose name reads like "also run
        the deterministic discovery lane".  A client that set it false (a
        reasonable reading) got an engagement holding only UI projection tasks,
        which are deliberately never claimable, so the run stalled in silence:
        no ready-task error, no blocker, nothing in the response.  Observed live
        on 2026-09-14 while starting a controlled run.

        Guards: never when a task is active (a real generation is in flight),
        never for a project with an existing generation (``global_rows`` empty
        is the caller's precondition), and at most once per five minutes so a
        graph that refuses to start cannot spin the poll loop.
        """

        # The poll hands this a tuple of task rows (``_run_engagement_workers``
        # returns tuples), so accept any sequence -- an ``isinstance(rows, list)``
        # guard here silently disabled the whole kickoff.
        if not isinstance(rows, (list, tuple)):
            return
        normalized_phase = str(phase or "").strip()
        if normalized_phase and normalized_phase not in _POOL_KICKOFF_PHASES:
            return
        # Any recorded graph generation means this is not an unstarted pool.
        # Historical projects whose task rows were cleaned up must wait for an
        # explicit operator resume; minting a new generation every poll turns a
        # stale projection into live scheduler demand.
        if str(latest_graph_run_status or "").strip():
            return
        active_statuses = {"running", "waiting_user", "blocked", "deferred"}
        # Only *real* tasks count as live work.  The derived worker-plan
        # projections carry a "running" supervisor row that nothing executes, so
        # treating them as active would block every kickoff.
        if any(
            str(row.get("status") or "").strip().lower() in active_statuses
            for row in _rows_of(rows)
            if not _is_projection_row(row)
        ):
            return
        now = time.monotonic()
        # A minute, not five: the graph is the driver of the obligation loop, and the
        # lane it depends on finishes work in seconds.  Waiting five minutes between
        # generations is what made a controlled run look frozen.
        if now - self._last_pool_kickoff_at.get(engagement_id, 0.0) < 60.0:
            return
        # One advance at a time per engagement, shared with the two continuation paths
        # (see ``_graph_advance_in_flight``).
        if self._advance_circuit_is_open(engagement_id):
            return
        if self._graph_advance_in_flight(engagement_id):
            return
        self._last_pool_kickoff_at[engagement_id] = now
        self._note_graph_advance_started(engagement_id)
        try:
            kickoff_started = time.monotonic()
            kickoff_response = _post_graph_run(
                client,
                f"/engagements/{quote(engagement_id, safe='')}/agent-framework/graph:run",
                {
                    "actor_id": "embedded_agent_worker",
                    # The batch has one definition for every driver (see
                    # ``_GRAPH_ADVANCE_MAX_NODES``): a smaller one keeps a call inside the
                    # HTTP timeout and lets the cadence drive the rest.
                    "max_nodes": _GRAPH_ADVANCE_MAX_NODES,
                    "require_langgraph": True,
                    "handler_mode": "production_plan",
                    "reason": "worker pool enabled with no graph generation yet; starting the authoritative Agent graph",
                },
                timeout_seconds=self.config.graph_advance_timeout_seconds,
            )
            self._note_advance_success(engagement_id)
            self._report_advance_cost(
                engagement_id,
                source="kickoff",
                elapsed_seconds=time.monotonic() - kickoff_started,
                response=kickoff_response,
            )
        except Exception as exc:  # noqa: BLE001 - one kickoff failure must not break the poll
            self._note_advance_failure(engagement_id, exc)
            print(
                f"[daemon] pool-kickoff {engagement_id}: graph:run failed: {type(exc).__name__}: {exc}",
                flush=True,
            )
            return
        finally:
            self._note_graph_advance_finished(engagement_id)
        created = 0
        materializations = (
            kickoff_response.get("host_stage_materializations")
            if isinstance(kickoff_response, dict)
            else None
        )
        if isinstance(materializations, list):
            created = sum(
                len(item.get("created_task_ids") or ())
                for item in materializations
                if isinstance(item, dict)
            )
        if created <= 0 and not any(
            str(row.get("status") or "").strip().lower() not in {"completed", "failed", "cancelled"}
            for row in _rows_of(rows)
        ):
            # A kickoff on a board with nothing left to run is another chance spent: record it
            # for the settle, which needs the count to survive a restart.  This is the path a
            # finished run actually takes -- its global rows are already gone, so the idle
            # continuation returns early and the kickoff is the only advance that runs at all
            # (measured on the fourth acceptance run, 2026-09-21).
            self._record_no_progress_mark(
                client,
                engagement_id=engagement_id,
                reason="kickoff_materialised_nothing_on_terminal_board",
            )
        print(f"[daemon] pool-kickoff {engagement_id}: started the authoritative graph", flush=True)


    def _continue_idle_global_graph(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
        tasks: Any = None,
        phase: str = "",
        latest_graph_run_status: str = "",
    ) -> None:
        """Advance a stalled global generation (stage-4 real-test finding).

        The normal advance path runs only when a worker finished during this
        poll.  If the last worker of a generation completes in one poll while
        siblings are still running, the graph is not advanced in that poll
        (sibling pending), and no later poll has a finished worker, so the
        generation stays parked forever.  This method closes that window:
        when every global graph task is terminal and none is ready/running,
        ask LangGraph to materialize the next generation.  Debounced so a
        no-op graph run (no next generation yet) is not retried every poll.
        """
        now = time.monotonic()
        cached_policy = self._last_pool_policy.get(engagement_id)
        if cached_policy is not None and now - cached_policy[2] < self._POOL_POLICY_TTL:
            enabled, paused, _ = cached_policy
            if not enabled or paused:
                return
        rows = tasks
        if rows is None:
            try:
                snapshot = client.get_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
                )
            except Exception:  # noqa: BLE001 - best-effort
                return
            rows = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        if not isinstance(rows, (list, tuple)):
            return
        global_rows = [row for row in rows if isinstance(row, dict) and _is_global_graph_runtime_task(row)]
        if not global_rows:
            print(f"[daemon] idle-advance {engagement_id}: no global graph tasks", flush=True)
            # An enabled pool whose graph never started is not "idle": it is a
            # run that will never happen.  Start it (once) instead of printing
            # a line nobody reads.
            self._kick_off_unstarted_pool_graph(
                client,
                engagement_id=engagement_id,
                rows=rows,
                phase=phase,
                latest_graph_run_status=latest_graph_run_status,
            )
            return
        statuses = {str(row.get("status") or "").strip().lower() for row in global_rows}
        terminal = {"completed", "failed", "cancelled", "blocked"}
        if not statuses <= terminal:
            # A task the *model* can still fix must not park the run.  Measured on the third
            # acceptance run (r25): the Stage-1 worker's final answer omitted the
            # applicability records the contract asks for, the worker recorded
            # `structured_output_invalid` and left the task `deferred`, and nothing in the
            # system ever resumes a deferred task -- so the generation never advanced again.
            # Re-queue those (bounded by the worker's own retry budget, which recorded the
            # attempt on the task) and let the pool give them the correction; a deferred task
            # awaiting an operator gate is left alone.
            requeued = self._requeue_recoverable_deferred_tasks(
                client, engagement_id=engagement_id, rows=global_rows
            )
            if requeued:
                print(
                    f"[daemon] idle-advance {engagement_id}: re-queued {requeued} recoverable "
                    "deferred task(s) for another turn",
                    flush=True,
                )
            remaining = {
                str(row.get("status") or "").strip().lower()
                for row in global_rows
                if str(row.get("status") or "").strip().lower() not in terminal
            }
            if remaining:
                print(f"[daemon] idle-advance {engagement_id}: non-terminal {sorted(remaining)}", flush=True)
                return
        # A completed generation only needs an idle graph advance when a
        # worker actually finished in this process recently (the parked-
        # generation window).  Old/completed engagements must never serialize
        # 60s+ graph:run calls on every poll or after a restart; they would
        # starve active runs.  Task updated_at is refreshed by lease sweeps,
        # so the authoritative signal is the in-process completion tracker.
        if not (statuses & {"ready", "running", "waiting_user"}):
            # A closed generation must still be advanced when the worker
            # completion is old.  Measured live (eng_v2d_accept_20260914_dvwa_full_r3):
            # a URL-target run parked at `stage1_summary` forever -- its only
            # worker completions were more than 300s old, so every later poll
            # returned here and the run was left with no executor at all (graph
            # state: current_node=stage1_summary, stage1_completion_status=None,
            # last_service_handler_node=None, while the handoff basis
            # web_assessment_id + stage2_ready_asset_ids was already present).
            # Retry on a slow cadence instead of giving up permanently; the
            # no-op detector below still backs off a graph that keeps executing
            # an already-complete node.
            if now - self._last_worker_completion_at.get(engagement_id, 0.0) > 300.0:
                if now - self._last_idle_graph_advance_at.get(engagement_id, 0.0) < 300.0:
                    print(
                        f"[daemon] idle-advance {engagement_id}: slow-cadence wait "
                        f"(no recent worker completion)",
                        flush=True,
                    )
                    if self._note_no_progress_when_nothing_can_run(engagement_id, tasks=tasks):
                        # Record it: the settle counts chances durably, so a restart cannot
                        # hand a parked run another six of them.
                        self._record_no_progress_mark(
                            client,
                            engagement_id=engagement_id,
                            reason="slow_cadence_wait_on_terminal_board",
                        )
                    return
        # A generation that ended with only failures must not trigger an
        # endless advance loop (observed: the graph re-materialized the same
        # failed task every 120s, flooding logs and blocking progress).
        if statuses and statuses <= {"failed"}:
            now_ts = time.monotonic()
            last = self._last_idle_failed_advance_at.get(engagement_id, 0.0)
            if now_ts - last < 300.0:
                print(f"[daemon] idle-advance {engagement_id}: failed-generation backoff", flush=True)
                return
            self._last_idle_failed_advance_at[engagement_id] = now_ts
            print(
                f"[daemon] idle-advance {engagement_id}: failed-only generation, no auto-advance; retry later",
                flush=True,
            )
            return
        noop = self._last_idle_graph_advance_noop.get(engagement_id, True)
        cooldown = 120.0 if noop else 15.0
        elapsed = now - self._last_idle_graph_advance_at.get(engagement_id, 0.0)
        if elapsed < cooldown:
            print(
                f"[daemon] idle-advance {engagement_id}: cooldown {elapsed:.1f}/{cooldown:.0f}s "
                f"noop={noop}",
                flush=True,
            )
            return
        print(f"[daemon] idle-advance {engagement_id}: advancing (statuses={sorted(statuses)})", flush=True)
        if self._advance_circuit_is_open(engagement_id):
            return
        if self._graph_advance_in_flight(engagement_id):
            # One advance at a time for one ledger: this path and the completed-task
            # continuation both post ``graph:run``, and r23 showed what stacking them
            # costs (every call timed out while the server finished the work anyway).
            print(
                f"[daemon] idle-advance {engagement_id}: an advance is already running",
                flush=True,
            )
            return
        self._note_graph_advance_started(engagement_id)
        try:
            idle_started = time.monotonic()
            response = _post_graph_run(
                client,
                f"/engagements/{quote(engagement_id, safe='')}/agent-framework/graph:run",
                {
                    "actor_id": "embedded_agent_worker",
                    "max_nodes": _GRAPH_ADVANCE_MAX_NODES,
                    "require_langgraph": True,
                    "handler_mode": "production_plan",
                    "reason": "continue authoritative LangGraph after idle generation close",
                },
                timeout_seconds=self.config.graph_advance_timeout_seconds,
            )
            self._note_advance_success(engagement_id)
            self._report_advance_cost(
                engagement_id,
                source="idle",
                elapsed_seconds=time.monotonic() - idle_started,
                response=response,
            )
        except Exception as exc:  # noqa: BLE001 - one advance failure must not break the poll
            self._note_advance_failure(engagement_id, exc)
            # A failed advance is not progress either, so it counts toward the same streak
            # that lets a pool with open obligations settle with named gaps.  Without this a
            # graph that only ever times out kept its engagement driven forever: the streak
            # advanced on *no-op successes* only, and a timeout is neither.
            self._idle_noop_streak[engagement_id] = (
                self._idle_noop_streak.get(engagement_id, 0) + 1
            )
            print(f"[daemon] idle-advance {engagement_id}: graph:run failed: {type(exc).__name__}: {exc}", flush=True)
            return
        finally:
            self._note_graph_advance_finished(engagement_id)
        self._last_idle_graph_advance_at[engagement_id] = now
        materializations = response.get("host_stage_materializations") if isinstance(response, dict) else ()
        created = 0
        if isinstance(materializations, list):
            created = sum(
                len(item.get("created_task_ids") or ())
                for item in materializations
                if isinstance(item, dict)
            )
        # Materializing new tasks is the only real progress signal.  A graph
        # that keeps "executing" already-completed nodes is a no-op and must
        # fall back to the long cooldown instead of spinning every 15s.
        self._last_idle_graph_advance_noop[engagement_id] = created <= 0
        # The streak is what lets a pool with open obligations settle: one no-op advance is
        # noise, six in a row say the loop cannot make progress on what is left.
        self._idle_noop_streak[engagement_id] = (
            self._idle_noop_streak.get(engagement_id, 0) + 1 if created <= 0 else 0
        )
        if created <= 0:
            # Record the chance where the wall-clock cost actually happens: an advance that
            # materialised nothing.  The slow-cadence branch this used to sit in is not always
            # reached -- a run whose global rows are already gone takes the "no global graph
            # tasks" path -- and the settle needs the count to survive a restart (measured on
            # the fourth acceptance run, 2026-09-21: 155 obligations owed while the run kept
            # advancing and spending, with the streak reset by every restart).
            self._record_no_progress_mark(
                client,
                engagement_id=engagement_id,
                reason="advance_materialised_nothing",
            )

    def _requeue_recoverable_deferred_tasks(
        self,
        client: Any,
        *,
        engagement_id: str,
        rows: Sequence[Any],
    ) -> int:
        """Put deferred tasks the *model* can still fix back on the queue.

        A deferred task is parked: nothing claims it, and the idle continuation waits on it,
        so a model-recoverable contract failure ended the run's progress (r25).  A task whose
        failure category is not one of the hard stops, and which still has retry budget, is
        put back to ``ready`` with the reason it was deferred; the worker then sees the
        correction.  An operator-gated task is left exactly as it is.
        """

        hard_stops = {
            "operator_gate",
            "human_gate",
            "gave_up_without_plan",
            "max_turns_reached",
            "task_wall_clock",
            "tool_wall_clock_exceeded",
            "token_budget_exhausted",
            "tool_budget_exhausted",
            "tool_call_budget_exceeded",
            "subagent_budget_exhausted",
        }
        requeued = 0
        for row in rows or ():
            if str(row.get("status") or "").strip().lower() != "deferred":
                continue
            metadata = row.get("metadata") if isinstance(row.get("metadata"), Mapping) else {}
            attribution = (
                metadata.get("failure_attribution")
                if isinstance(metadata.get("failure_attribution"), Mapping)
                else {}
            )
            category = str(attribution.get("category") or metadata.get("failure_category") or "").strip().lower()
            if not category or category in hard_stops:
                continue
            attempts = safe_int(metadata.get("contract_failure_count"), default=0)
            if attempts >= MAX_CONTRACT_AUTO_RETRIES:
                continue
            task_id = str(row.get("task_id") or "")
            if not task_id:
                continue
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}:update",
                    {
                        "actor_id": "embedded_agent_worker",
                        "status": "ready",
                        "next_action": str(metadata.get("contract_retry_summary") or "retry the contract"),
                        "metadata": {"auto_continue_reason": "structured_output_contract_retry"},
                    },
                )
            except Exception:  # noqa: BLE001 - one failed re-queue must not end the poll
                continue
            requeued += 1
        return requeued

    def _graph_advance_in_flight(self, engagement_id: str) -> bool:
        """Whether one graph advance for this engagement is still running.

        Three drivers post ``graph:run`` for the same ledger: the pool kickoff, the
        continuation after a completed worker generation, and the idle continuation.  The
        cadence is a minute and an advance is minutes, so "one at a time" has to be one
        marker shared by all three, not one per caller.
        """

        return str(engagement_id) in self._pool_kickoff_in_flight

    def _note_graph_advance_started(self, engagement_id: str) -> None:
        self._pool_kickoff_in_flight.add(str(engagement_id))

    def _note_graph_advance_finished(self, engagement_id: str) -> None:
        self._pool_kickoff_in_flight.discard(str(engagement_id))

    def _set_state(self, **changes: Any) -> None:
        with self._lock:
            for key, value in changes.items():
                if hasattr(self._state, key):
                    setattr(self._state, key, value)

    def _state_value(self, key: str) -> int:
        with self._lock:
            return int(getattr(self._state, key, 0) or 0)

    def _dispatch_closure_work(
        self,
        client: UrlLibJsonHttpClient,
        *,
        engagement_id: str,
    ) -> None:
        """Run a finished engagement's closure work without waking the pool.

        The report writer is the one piece of a run that still has to happen after
        every Host run is terminal, and it has a dedicated dispatch route (the same
        one the poll uses below).  Everything else on a terminal engagement's board
        is a leftover: the sweep retires it with a reason, and nothing is claimed.
        """

        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - closure dispatch must never break the poll
            return
        tasks = snapshot.get("tasks") if isinstance(snapshot, dict) else ()
        if not isinstance(tasks, list):
            return
        for task in tasks:
            if not isinstance(task, dict) or not _is_report_writer_task(task):
                continue
            if str(task.get("status") or "").lower() != "ready":
                continue
            self._dispatch_report_writer_task(client, engagement_id=engagement_id, task=task)
            return

    def _watch_undrivable_closure_tasks(
        self,
        client: Any,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> None:
        """Say out loud when a completion-chain task has no driver.

        A closure task (evidence judge / report recovery) is deliberately exempt
        from the finished-project sweep so it can still run.  On a finished
        project whose pool is disabled or paused, nothing drives it, and a
        ``deferred`` task then reads as "in progress" forever -- measured r13
        (2026-09-16): ``host_report_recovery`` sat deferred with the reason
        "Automatic repair retry for a repairable runtime task" while no poll
        could ever pick it up.  The daemon already re-claims every poll, so the
        actionable value is the diagnosis: name the task and what would resume
        it, instead of leaving an unexplained pending state on the board.
        """

        policy = self._last_pool_policy.get(engagement_id)
        if policy is None or (policy[0] and not policy[1]):
            # An enabled, unpaused pool is itself the driver.
            return
        pending: list[str] = []
        pending_metadata: dict[str, dict] = {}
        for row in _rows_of(tasks):
            if not isinstance(row, dict) or not _is_closure_task(row):
                continue
            if str(row.get("status") or "").strip().lower() not in {
                "deferred",
                "ready",
                "planned",
                "blocked",
            }:
                continue
            lease = row.get("lease") if isinstance(row.get("lease"), dict) else {}
            if str(lease.get("status") or "") == "active":
                continue
            task_id = str(row.get("task_id") or "")
            if task_id:
                pending.append(task_id)
                metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
                pending_metadata[task_id] = metadata
        pending_ids = tuple(sorted(pending))
        if not pending_ids:
            self._undrivable_closure_warned.pop(engagement_id, None)
            return
        # Staged, bounded response: name it once, then drive it once, then record
        # it as a blocker.  "未决不得静默" does not mean "silently retry forever":
        # the retry is one bounded attempt (the completion chain writes the
        # report, so leaving it pending is worse), and a task that is still
        # undrivable afterwards becomes an explicit blocker rather than a state
        # that reads as "in progress".
        stages = self._closure_driver_stage.setdefault(engagement_id, {})
        if self._undrivable_closure_warned.get(engagement_id) != pending_ids:
            self._undrivable_closure_warned[engagement_id] = pending_ids
            print(
                f"[daemon] {len(pending_ids)} closure task(s) have no driver in "
                f"{engagement_id} (pool disabled/paused): {', '.join(pending_ids[:3])}",
                flush=True,
            )
            for task_id in pending_ids[:5]:
                try:
                    client.post_json(
                        (
                            f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                            f"tasks/{quote(task_id, safe='')}:update"
                        ),
                        {
                            "actor_id": "embedded_agent_worker",
                            "status": None,
                            # A code the console phrases; the daemon's own log line above keeps
                            # the diagnosis for the operator who is reading logs.
                            "next_action": "awaiting_worker_pool_driver",
                        },
                    )
                    stages[task_id] = "annotated"
                except Exception:  # noqa: BLE001 - diagnosis must not break the poll.
                    continue
            return
        for task_id in pending_ids[:5]:
            stage = stages.get(task_id, "")
            if stage == "blocked":
                continue
            if stage == "annotated":
                # a task that is *itself* an automatic retry has already had
                # its one bounded attempt -- retrying it again is how the chain
                # forked 168 ``retry.report_writer.*`` tasks on r21.  Mark it
                # undrivable instead of minting generation N+1.
                if bool(pending_metadata.get(task_id, {}).get("automatic_retry")):
                    try:
                        client.post_json(
                            (
                                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                                f"tasks/{quote(task_id, safe='')}:update"
                            ),
                            {
                                "actor_id": "embedded_agent_worker",
                                "status": "blocked",
                                "blockers": ["automatic_retry_already_attempted"],
                                "summary": (
                                    "Automatic retry already attempted and the task is still "
                                    "undriven; waiting for an operator or a pool."
                                ),
                            },
                        )
                    except Exception:  # noqa: BLE001 - diagnosis must not break the poll
                        continue
                    stages[task_id] = "blocked"
                    continue
                # One bounded automatic attempt: the closure chain is what writes
                # the report, so an undriven one is worth one retry.
                try:
                    client.post_json(
                        (
                            f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                            f"tasks/{quote(task_id, safe='')}:retry"
                        ),
                        {
                            "actor_id": "embedded_agent_worker",
                            "branch_mode": "retry",
                            "status": "ready",
                            "reason": "closure task had no driver; one automatic attempt",
                            "metadata": {"automatic_retry": True, "closure_chain": True},
                        },
                    )
                except Exception:  # noqa: BLE001
                    continue
                stages[task_id] = "retried"
                continue
            # Already retried and still undrivable: stop pretending it is running.
            try:
                client.post_json(
                    (
                        f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                        f"tasks/{quote(task_id, safe='')}:update"
                    ),
                    {
                        "actor_id": "embedded_agent_worker",
                        "status": "blocked",
                        "blockers": ["awaiting_driver_after_retry"],
                        # Same shape as the annotation above: the blocker names the state, the
                        # console says what to do about it.
                        "next_action": "worker_pool_driver_blocked",
                    },
                )
            except Exception:  # noqa: BLE001
                continue
            stages[task_id] = "blocked"

    def _open_obligation_count(self, client: Any, engagement_id: str) -> tuple[int, str]:
        """How many obligations the ledger still owes, and why it could not be read.

        Read from the projection the console and the acceptance readings use, so "the run is
        finished" has one source: the ledger, not the task board.
        """

        try:
            view = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/obligations"
            )
        except Exception as exc:  # noqa: BLE001 - an unreadable ledger must not block a settle
            return 0, f"obligations_unreadable:{type(exc).__name__}"
        summary = view.get("summary") if isinstance(view, Mapping) else None
        if not isinstance(summary, Mapping):
            return 0, "obligations_unreadable:no_summary"
        return int(summary.get("open_obligation_count") or 0), ""

    def _ledger_owes_work(self, client: Any, engagement_id: str) -> bool:
        """True when the obligation ledger still owes conclusions for this engagement.

        This is the authority on "is this run finished" -- the same projection the console
        and the acceptance readings use.  An unreadable ledger answers ``False``: a reading
        nobody can take must not be the reason a pool never retires.
        """

        return self._open_obligation_count(client, engagement_id)[0] > 0

    def _record_unfinished_obligation_gaps(self, client: Any, *, engagement_id: str) -> int:
        """Write the platform's named gap for every obligation nobody settled.

        Called only on the way out, right before the pool is retired: from that moment
        nothing drives the engagement, so an obligation left ``pending`` would read as work
        still in flight forever.  Each gap states what happened, not what was found --
        ``not_attempted`` or ``inconclusive`` with a reason, never an acceptance.

        Returns how many were written, so the pool's own retirement note can say it.
        """

        try:
            view = client.get_json(f"/engagements/{quote(engagement_id, safe='')}/obligations")
        except Exception as exc:  # noqa: BLE001 - a failed write is retried next poll
            print(
                f"[daemon] obligation-gap {engagement_id}: read failed: {type(exc).__name__}",
                flush=True,
            )
            return 0
        rows = view.get("obligations") if isinstance(view, Mapping) else None
        if not isinstance(rows, list):
            return 0
        from .obligations import MISSING_NO_DRIVER_AT_RETIREMENT  # noqa: PLC0415

        written = 0
        for row in rows:
            if not isinstance(row, Mapping) or row.get("terminal"):
                continue
            obligation_id = str(row.get("obligation_id") or "")
            if not obligation_id:
                continue
            missing = [str(item) for item in (row.get("missing") or ()) if str(item).strip()]
            try:
                client.post_json(
                    f"/engagements/{quote(engagement_id, safe='')}/obligations:record-gap",
                    {
                        "actor_id": "embedded_agent_worker",
                        "obligation_id": obligation_id,
                        "status": "not_attempted",
                        # A code, not a sentence: the console words it, and a platform
                        # writing prose here would put English in a Chinese console.
                        "reason": MISSING_NO_DRIVER_AT_RETIREMENT,
                        "missing": [*missing, MISSING_NO_DRIVER_AT_RETIREMENT],
                    },
                )
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the rest
                print(
                    f"[daemon] obligation-gap {obligation_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
                continue
            written += 1
        if written:
            print(
                f"[daemon] obligation-gap {engagement_id}: {written} unsettled "
                "obligation(s) closed with a named gap before retiring the pool",
                flush=True,
            )
        return written

    def _engagement_may_retire(
        self, *, structurally_finished: bool, ledger_owes_work: bool
    ) -> bool:
        """Whether nothing more will be driven for this engagement.

        Both halves are required.  "Structurally finished" describes the runtime snapshot
        (every Host run terminal, the graph at its terminal role); it says nothing about the
        work.  Retiring on it alone leaves obligations nobody will ever drive -- measured on
        r25 (2026-09-20): the pool stayed enabled with 12 open obligations, re-read them on
        every poll, and the daemon logged "the pool keeps driving" while driving nothing,
        because the structurally-finished branch is also the branch that skips the graph.
        """

        return bool(structurally_finished) and not ledger_owes_work

    def _settle_completed_engagement_pool(
        self,
        client: Any,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> None:
        """Turn the worker pool off once a finished engagement has no claimable work.

        r8 and r9 both ended their acceptance runs with ``desired_state=running``
        and needed a manual operator stop, because nothing in the system ever
        retires the pool when the report is written.  The settle happens exactly
        once, and only after every Host run is terminal *and* nothing claimable
        is left, so it can never cut a real worker short.  A pending
        report-writer task postpones the settle: the idempotent report fallback
        runs inside the worker loop that a disabled pool skips.
        """

        if engagement_id in self._completed_pool_settled:
            return
        rows = _rows_of(tasks)
        if any(_is_real_ready_task(row) for row in rows):
            return
        # A worker that is *in flight* is not "claimable work" -- it is work already being
        # done, and the pool must not retire underneath it.  Measured on the first authorized
        # full run (r27, 2026-09-22): the settle fired at 05:35:3x while a web-surface worker was
        # mid tool-loop, closed it as a leftover, and the worker's 05:37 report put the task back
        # to `ready` with the pool already disabled -- a ready task with no driver, a run cut
        # short, and no report.  Waiting for the running task to report is the cheap half; the
        # reopen below is the other half.
        running = [
            row for row in rows if str(row.get("status") or "").strip().lower() == "running"
        ]
        if running:
            print(
                f"[daemon] settle {engagement_id}: {len(running)} task(s) still running "
                f"({', '.join(str(row.get('task_id'))[:40] for row in running[:3])}); "
                "the pool waits for them",
                flush=True,
            )
            return
        # The ledger decides whether the run is finished, not the task board.  Measured on
        # the second acceptance run (r24): the pool settled "every Host run is terminal and
        # no claimable task remains" while **13 obligations were still open** -- the graph
        # had been stopped at its node budget, and once the pool was off nothing drove it
        # again, so those units were never decided.  Keeping the pool alive while the ledger
        # still owes work lets the idle continuation advance the graph; a stretch of advances
        # that creates no work at all is the evidence that it cannot make progress, and the
        # settle then names the gap instead of hiding it.
        open_obligations, obligation_note = self._open_obligation_count(client, engagement_id)
        # The no-op streak is in memory, so a restart gave a parked run a fresh count and the
        # ledger stayed "owed" for as long as someone kept restarting the daemon (measured on
        # the fourth acceptance run, 2026-09-21: 155 obligations pending across five
        # restarts).  A durable reading says the same thing without depending on uptime: the
        # board has nothing left to run and the run has been quiet for long enough that no
        # driver is coming.
        board_terminal = not any(
            str(row.get("status") or "").strip().lower()
            not in {"completed", "failed", "cancelled"}
            for row in rows
        )
        quiet_since = _rows_latest_activity(rows)
        quiet = bool(quiet_since) and (time.time() - quiet_since) > _SETTLE_AFTER_QUIET_SECONDS
        # The durable count of chances: marks this daemon (or a previous one) recorded when the
        # loop ran on a board with nothing to run.  Survives restarts; the in-memory streak does
        # not.
        marks = self._recorded_no_progress_marks(client, engagement_id=engagement_id)
        if (
            open_obligations
            and self._idle_noop_streak.get(engagement_id, 0) < _SETTLE_AFTER_NOOP_STREAK
            and marks < _SETTLE_AFTER_NOOP_STREAK
            and not (board_terminal and quiet)
        ):
            print(
                f"[daemon] settle {engagement_id}: {open_obligations} obligation(s) still open "
                f"({obligation_note or 'open_obligations'}); the pool keeps driving",
                flush=True,
            )
            return
        pending_statuses = {"planned", "ready", "running", "waiting_user", "deferred", "blocked"}
        if any(
            _is_report_writer_task(row)
            and str(row.get("status") or "").strip().lower() in pending_statuses
            for row in rows
        ):
            return
        # The other half of C.112a: retiring the pool means *nobody will drive* whatever is
        # still open, so every obligation still owing a conclusion gets the platform's own
        # named gap first.  Without this the run ends with obligations left ``pending`` --
        # no driver, no terminal state, and a reader who cannot tell them from work in
        # flight (r25, 2026-09-20: 12 of them).  The status is deliberately one of the two
        # unsettled ones; the platform never authors a finding.
        gaps_recorded = 0
        if open_obligations:
            gaps_recorded = self._record_unfinished_obligation_gaps(
                client, engagement_id=engagement_id
            )
        # F66 (I-A at engagement level): a settle means *nobody will drive*
        # whatever is still on the board.  r21 settled its pool while 169 tasks
        # were still ready/deferred/blocked; nothing ever touched them again and
        # the board read as "work waiting for a driver" for the rest of the
        # project's life.  Close them here first, one auditable event each, so
        # "settled" and "no open work" are the same statement.
        leftovers = [
            row
            for row in rows
            if str(row.get("status") or "").strip().lower()
            not in {"completed", "failed", "cancelled"}
        ]
        if leftovers:
            self._close_terminal_leftovers(
                client,
                engagement_id=engagement_id,
                rows=leftovers,
            )
        self._completed_pool_settled.add(engagement_id)
        try:
            client.put_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/worker-pool",
                {
                    "actor_id": "embedded_agent_worker",
                    "enabled": False,
                    "paused": False,
                    "reason": (
                        "engagement completed: every Host run is terminal and no "
                        "claimable task remains"
                        + (
                            f"; {gaps_recorded} unsettled obligation(s) closed with a named gap"
                            if gaps_recorded
                            else ""
                        )
                    ),
                    "notes": (
                        "Settled automatically. Enable the pool again (or continue a "
                        "session) to start new work for this engagement."
                    ),
                },
            )
        except Exception:  # noqa: BLE001 - retry the settle on a later poll.
            self._completed_pool_settled.discard(engagement_id)

    def _reopen_settled_engagement_for_new_work(
        self,
        client: Any,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> None:
        """A settled pool stays settled only while nothing is workable.

        The settle closes whatever is open at that moment; a worker that reports *afterwards* can
        put a task back on the board (r27, 2026-09-22: a `ready` task with the pool disabled, and
        nothing would ever claim it).  The invariant is "no workable task without a driver", so
        the pool comes back instead of the task being closed -- the worker just decided there is
        work to do, and closing it here would throw that away.
        """

        if engagement_id not in self._completed_pool_settled:
            return
        rows = _rows_of(tasks)
        if not any(_is_real_ready_task(row) for row in rows):
            return
        self._completed_pool_settled.discard(engagement_id)
        self._finished_engagements.pop(engagement_id, None)
        self._idle_noop_streak[engagement_id] = 0
        try:
            client.put_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/worker-pool",
                {
                    "actor_id": "embedded_agent_worker",
                    "enabled": True,
                    "paused": False,
                    "reason": (
                        "work appeared after the engagement settled (a worker reported its next "
                        "step); the pool is driving it"
                    ),
                    "notes": (
                        "Reopened automatically so a claimable task never waits without a driver."
                    ),
                },
            )
        except Exception as error:  # noqa: BLE001 - the next poll retries the reopen.
            print(f"[daemon] reopen {engagement_id}: {type(error).__name__}: {error}", flush=True)
            self._completed_pool_settled.add(engagement_id)
            return
        print(
            f"[daemon] reopen {engagement_id}: work appeared after the settle; "
            "the pool is driving again",
            flush=True,
        )

    def _close_terminal_leftovers(
        self,
        client: Any,
        *,
        engagement_id: str,
        rows: list[dict[str, Any]],
    ) -> None:
        """Close the work a settled engagement will never drive (F66, I-A).

        The sweep is deliberately *not* exempting closure tasks here: the pool
        is being disabled, so "a closure task may still run" is exactly the
        assumption r21 disproved (178 retries minted over ~12 hours, 154 still
        ready).  Each close is one auditable event carrying the reason.
        """

        for row in rows:
            task_id = str(row.get("task_id") or "")
            if not task_id:
                continue
            # A running row belongs to a worker that is still deciding; cancelling it from here
            # is how a settled pool came to strand a task the worker then re-opened (r27).  The
            # settle waits for running tasks now, and this guard keeps a late arrival from being
            # closed by the sweep that follows it.
            if str(row.get("status") or "").strip().lower() == "running":
                continue
            try:
                client.post_json(
                    (
                        f"/engagements/{quote(engagement_id, safe='')}"
                        f"/agent-runtime/tasks/{quote(task_id, safe='')}:update"
                    ),
                    {
                        "actor_id": "embedded_agent_worker",
                        "status": "cancelled",
                        "next_action": (
                            "engagement_settled_task_closed"
                        ),
                        "metadata": {
                            "terminal_closure": True,
                            "terminal_closure_reason": "engagement_settled",
                        },
                    },
                )
            except Exception as exc:  # noqa: BLE001 - a failed close is retried next poll
                print(
                    f"[daemon] terminal-closure {task_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )

    def _watch_unclaimed_ready_tasks(
        self,
        client: Any,
        *,
        engagement_id: str,
        tasks: Any,
    ) -> None:
        """Annotate ready work that stayed unclaimed past the watchdog window.

        A ready task the daemon will not claim is a *silent* stall: the board
        shows pending work, the poll keeps returning nothing and no event says
        why -- which is exactly how the r9 acceptance run parked for 15 minutes.
        The daemon already re-claims every poll, so the actionable value is
        diagnosability: record one bounded update on the task naming how long it
        waited and what the pool policy was, so a stall shows up in the event
        stream instead of looking like an idle project.
        """

        ready_ids = tuple(
            sorted(
                str(row.get("task_id") or "")
                for row in _rows_of(tasks)
                if _is_real_ready_task(row) and str(row.get("task_id") or "")
            )
        )
        if not ready_ids:
            self._unclaimed_ready_since.pop(engagement_id, None)
            self._unclaimed_ready_warned.pop(engagement_id, None)
            return
        policy = self._last_pool_policy.get(engagement_id)
        if policy is not None and (not policy[0] or policy[1]):
            # Disabled/paused pools are supposed to leave ready work untouched:
            # that is operator intent, not a stall.
            self._unclaimed_ready_since.pop(engagement_id, None)
            return
        now_mono = time.monotonic()
        since, seen_ids = self._unclaimed_ready_since.get(engagement_id, (now_mono, ()))
        if seen_ids != ready_ids:
            self._unclaimed_ready_since[engagement_id] = (now_mono, ready_ids)
            self._unclaimed_ready_warned.pop(engagement_id, None)
            return
        waited = now_mono - since
        if waited < self._UNCLAIMED_READY_WATCHDOG_SECONDS:
            return
        if self._unclaimed_ready_warned.get(engagement_id) == ready_ids:
            return
        self._unclaimed_ready_warned[engagement_id] = ready_ids
        print(
            f"[daemon] {len(ready_ids)} ready task(s) unclaimed for {waited:.0f}s in "
            f"{engagement_id}: {', '.join(ready_ids[:5])}",
            flush=True,
        )
        for row in _rows_of(tasks):
            if not _is_real_ready_task(row):
                continue
            task_id = str(row.get("task_id") or "")
            if not task_id:
                continue
            try:
                client.post_json(
                    (
                        f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/"
                        f"tasks/{quote(task_id, safe='')}:update"
                    ),
                    {
                        "status": "ready",
                        "summary": (
                            f"Ready for {waited / 60.0:.0f} minute(s) with no claimant; "
                            "the worker pool is enabled and not paused."
                        ),
                        "actor_id": "embedded_agent_worker",
                        "metadata": {
                            "unclaimed_watchdog": {
                                "waited_seconds": int(waited),
                                "ready_task_ids": list(ready_ids[:20]),
                                "pool_enabled": bool(policy[0]) if policy else None,
                                "pool_paused": bool(policy[1]) if policy else None,
                            }
                        },
                    },
                )
            except Exception:  # noqa: BLE001 - one annotation failure must not break the poll
                continue

    def _pause_engagement_on_budget_exhaustion(
        self,
        client: Any,
        engagement_id: str,
        reason: str,
    ) -> None:
        """Pause the worker pool once when the engagement budget gate trips.

        The budget gate is re-evaluated on every poll, so a plain PUT on each
        pass would emit duplicate pause events and churn the store.  Latching
        per engagement keeps the daemon from repeatedly re-claiming the same
        still-ready tasks and lets the control plane project the Host run as
        paused instead of ``running``, which removes the contradictory
        "running + task ready, waiting to start" UI state after a budget stop.
        """
        if engagement_id in self._budget_paused_engagements:
            return
        self._budget_paused_engagements.add(engagement_id)
        # Preserve the pool's enabled state: this call only adds a pause.  The
        # first version wrote ``enabled=True`` unconditionally, which turned an
        # operator's disabled finished run back on (r7/r12s, 2026-09-16).
        enabled = True
        try:
            current = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/worker-pool"
            )
            policy = current.get("policy") if isinstance(current, dict) else {}
            if isinstance(policy, dict):
                enabled = bool(policy.get("enabled", True))
        except Exception:  # noqa: BLE001 - read-back is best effort.
            enabled = True
        try:
            client.put_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime/worker-pool",
                {
                    "actor_id": "embedded_agent_worker",
                    # Never flip a pool's enabled state: the pause only adds the
                    # pause.  Writing ``enabled=True`` here turned an operator's
                    # disabled finished run back on (r7/r12s, 2026-09-16).
                    "enabled": bool(enabled),
                    "paused": True,
                    "reason": reason,
                    "notes": (
                        "Auto-paused by the engagement budget gate; raise the "
                        "budget and resume to continue."
                    ),
                },
            )
        except Exception:
            # A transient failure must not permanently latch the pause; retry
            # on a later poll.
            self._budget_paused_engagements.discard(engagement_id)
            return
        self._stop_in_flight_claims(
            client,
            engagement_id=engagement_id,
            reason=_budget_interrupt_reason(reason),
        )

    def _stop_in_flight_claims(
        self,
        client: Any,
        *,
        engagement_id: str,
        reason: str,
    ) -> int:
        """Tell workers holding a claim to stop at the next safe boundary.

        The budget gate can only refuse *new* claims, so a claim already in flight keeps
        calling the model until its own per-task budget runs out.  Measured on the second
        authorized full run (r28, 2026-09-21): the pool auto-paused at the $0.05 cost gate
        and the run still spent $0.0417 across 12 more model calls.  The pause is not a
        reading, it is a statement about spending, so it has to reach the claim that is
        already running.

        The signal is the same in-process interrupt an operator pause uses.  The worker
        stops before its next provider request, reports a named blocker, releases the lease
        and leaves the task deferred -- resumable once the budget is raised.
        """

        try:
            snapshot = client.get_json(
                f"/engagements/{quote(engagement_id, safe='')}/agent-runtime?lightweight=1"
            )
        except Exception:  # noqa: BLE001 - the pause itself already happened.
            return 0
        if not isinstance(snapshot, dict):
            return 0
        signalled = 0
        for task in snapshot.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            status = str(task.get("status") or "").strip().lower()
            if status not in {"running", "leased"}:
                continue
            task_id = str(task.get("task_id") or "")
            if not task_id:
                continue
            signal_agent_task_interrupt(engagement_id, task_id, reason=reason)
            signalled += 1
        if signalled:
            print(
                f"[daemon] budget-stop {engagement_id}: asked {signalled} in-flight claim(s) "
                f"to stop ({reason})",
                flush=True,
            )
        return signalled


def _rows_latest_activity(rows: list[dict[str, Any]]) -> float:
    """Latest updated_at (epoch) across task rows, 0 when unparsable."""
    latest = 0.0
    for row in rows:
        raw = str(row.get("updated_at") or "")
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            latest = max(latest, dt.timestamp())
        except Exception:
            continue
    return latest


def _budget_interrupt_reason(gate_reason: str) -> str:
    """The interrupt reason that matches the gate which tripped.

    The worker reports the reason as its blocker, so naming the wrong dimension would send
    the operator to raise a budget that was never the wall.
    """

    lowered = str(gate_reason or "").lower()
    if "cost" in lowered:
        return "engagement_cost_budget_exhausted"
    if "tool" in lowered:
        return "engagement_tool_budget_exhausted"
    return "engagement_uncached_budget_exhausted"


#: Failed advances in a row before an engagement's advance is held back, and for how long.
_ADVANCE_FAILURE_STREAK_BEFORE_CIRCUIT = 3
_ADVANCE_CIRCUIT_COOLDOWN_SECONDS = 900.0


def _close_payload_next_action() -> str:
    """The code a closed row carries, in place of the action it had while it waited.

    The spine nodes were cancelled with ``keep_node_planned_for_prerequisites`` still on
    them, which reads as "still waiting" for work that will never come (measured on the
    fourth acceptance run, 2026-09-21).  A closure says what happened: the row was
    superseded before it ran.  A code, not a sentence -- the console words it.
    """

    return "superseded_before_execution"


def _post_graph_run(
    client: Any,
    path: str,
    payload: dict[str, Any],
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    """One graph advance with its own budget: the advance ceiling, and no retry.

    A graph advance is not a transient request.  It keeps executing inside the control plane
    after the client gives up, so retrying multiplies the work instead of recovering from it.
    The real client exposes ``post_json_with_budget``; the fakes in tests keep the plain
    ``post_json`` signature, which is what the fallback below calls.

    Measured live (2026-09-21, the second authorized full run): one advance of the live
    engagement did not finish inside 150s, the poll client timed out at 30s and retried, and
    three call sites per poll did the same -- while the control plane kept executing every
    abandoned advance.  py-spy caught nine concurrent ``_execute_engagement_agent_graph``
    handlers, most of them inside the report rebuild, one holding the GIL in a deepcopy.
    """

    budgeted = getattr(client, "post_json_with_budget", None)
    if callable(budgeted):
        return budgeted(path, payload, timeout_seconds=timeout_seconds, max_retries=0)
    return client.post_json(path, payload)


def _row_structurally_finished(row: dict[str, Any]) -> bool:
    """True when the engagement row shows nothing left for the daemon to advance.

    A structurally finished project must never be auto-advanced, auto-retried
    or re-probed by the daemon.  Operator actions (continue/fork/retry from the
    Web) prepare a new Host run first, which makes the row non-finished again.

    Two shapes are terminal, and both matter:

    * every Host run reached a terminal state (the disposal-lane shape), and
    * the graph reached its own terminal role and the close gate let it (the shape a run
      takes when its obligations were proved without the lane at all).

    The second was missing, so a run with no Host runs could never be structurally
    finished: measured on the 2026-09-18 stage-boundary run, ``graph_run=completed`` with
    the report written and ``open=0`` on the ledger, while the pool kept advancing
    generations until it was stopped by hand (C68).
    """
    phase = str(row.get("current_phase") or "").strip()
    metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
    host_run_count = safe_int(metrics.get("host_run_count"), default=0)
    running = safe_int(metrics.get("running_host_run_count"), default=0)
    prepared = safe_int(metrics.get("prepared_host_run_count"), default=0)
    completed = safe_int(metrics.get("completed_host_run_count"), default=0)
    failed = safe_int(metrics.get("failed_host_run_count"), default=0)
    cancelled = safe_int(metrics.get("cancelled_host_run_count"), default=0)
    if running:
        return False
    if prepared:
        # A prepared run is not terminal even when aggregate counters are
        # temporarily inconsistent during projection refresh.
        return False
    terminal_host_runs = completed + failed + cancelled
    if host_run_count > 0 and terminal_host_runs < host_run_count:
        # A persistent Host target run owns execution even when the completed
        # Stage-1/global graph remains the latest graph projection.  Treating
        # that stale `completed` value as project completion prevented the
        # embedded daemon from claiming a ready Host target task; an external
        # single-task worker then appeared to be the only working mode.
        return False
    if host_run_count > 0 and terminal_host_runs == host_run_count:
        return True
    if str(metrics.get("latest_graph_run_status") or "").strip() == "completed":
        return True
    if host_run_count <= 0:
        return False
    return phase == "host_run_review" and prepared == 0 and completed == host_run_count


def _runtime_tasks_cleanly_terminal(tasks: Any) -> bool:
    """True when no non-report-writer runtime task needs daemon attention.

    report_writer tasks are excluded: their generation is launched directly at
    Host terminal and must not keep a finished project inside the worker loop.
    """
    for row in _rows_of(tasks):
        if _is_report_writer_task(row):
            continue
        status = str(row.get("status") or "").strip().lower()
        if status in {"ready", "running", "waiting_user", "deferred", "failed", "blocked"}:
            return False
    return True


def _is_closure_task(task: dict[str, Any]) -> bool:
    """True for run-completion closure tasks that must still run after every
    Host run reached a terminal state.

    A structurally finished project must never re-open the Host proof-loop, but
    the project-level Evidence Judge and report recovery are part of the normal
    completion chain: they promote validated tool evidence into confirmed
    findings and close the report.  Blocking them (observed after the finished
    short-circuit landed) left L4/L5-validated findings out of the report.
    """
    if not isinstance(task, dict):
        return False
    metadata = _runtime_task_metadata(task)
    worker_kind = str(task.get("worker_kind") or "")
    task_id = str(task.get("task_id") or "").lower()
    if worker_kind in {
        "evidence_judge",
        "report_writer",
        # Post-run deliverables: distilling the successful path into a Skill
        # draft, and the knowledge/skill loading lanes, are part of finishing a
        # run -- not a re-open of the proof-loop.  On the r8 acceptance run the
        # sweep cancelled the freshly materialised `skill_distiller` task
        # ("Superseded: the engagement reached a terminal Host run"), so a run
        # with confirmed findings ended without any experience distillation.
        "skill_distiller",
        "knowledge_retriever",
        "skill_loader",
    }:
        return True
    if bool(metadata.get("host_stage_run_agent")):
        return bool(
            metadata.get("node_budget_recovery") is True
            and str(metadata.get("host_stage_node") or "").strip()
        )
    if bool(str(metadata.get("host_stage_node") or "").strip()):
        # Host stage nodes that are part of the closure (evidence judge and
        # report recovery) are allowed; proof-loop nodes are not.
        node = str(metadata.get("host_stage_node") or "").lower()
        return any(token in node for token in ("evidence_judge", "report_recovery"))
    return any(token in task_id for token in ("evidence.judge", "evidence_judge", "report_recovery"))


def _is_host_proof_task(task: dict[str, Any]) -> bool:
    """True for Host proof-loop tasks (run agent, host stages, command/L4/L5).

    Used by the single Host-run concurrency guard. Web/ASM and report_writer
    tasks are never filtered by this helper."""
    if not isinstance(task, dict):
        return False
    worker_kind = str(task.get("worker_kind") or "")
    if worker_kind == "host_pentest":
        return True
    task_id = str(task.get("task_id") or "").lower()
    return any(
        token in task_id
        for token in (
            "host_stage.",
            "run_agent",
            "host_pentest",
            "command_primit",
            "l4_control",
            "l5_impact",
            "host_evidence_judge",
            "host_repair_reflection",
            "host_checkpoint_resume",
            "host_report_recovery",
        )
    )


def _is_report_writer_task(task: dict[str, Any]) -> bool:
    metadata = _runtime_task_metadata(task)
    if bool(metadata.get("report_writer")):
        return True
    return str(task.get("worker_kind") or "").strip() == "report_writer"


def _runtime_task_metadata(task: dict[str, Any]) -> dict[str, Any]:
    value = task.get("metadata")
    return value if isinstance(value, dict) else {}


def _is_host_graph_runtime_task(task: dict[str, Any]) -> bool:
    metadata = _runtime_task_metadata(task)
    if metadata.get("host_target_loop"):
        return False
    if bool(str(metadata.get("host_stage_node") or "").strip()):
        return True
    # 1.3A: the run-agent task reports with host_stage_node mirroring the
    # current node, but recognize the task kind itself so graph continuation
    # survives even if a report lost the node mirror.
    return bool(metadata.get("host_stage_run_agent") and str(task.get("host_run_id") or "").strip())


def _is_global_graph_runtime_task(task: dict[str, Any]) -> bool:
    metadata = _runtime_task_metadata(task)
    return (
        str(metadata.get("source") or "").strip() == "agent_framework_service_handler"
        and bool(str(metadata.get("graph_node_id") or "").strip())
        and not _is_host_graph_runtime_task(task)
    )
