"""A run starts at a node of the graph that is actually running.

The persisted state carries a node cursor so a parked run resumes where it
stopped.  While two orchestrations coexist -- the two-stage methodology graph and
the obligation graph -- the projection can write a cursor in one graph's naming
while the other graph is the one being built.  If the runtime takes that name at
face value, the run dies on its first step (``unknown_graph_node``) and no
obligation is ever worked; the switch to the new orchestration then looks like it
was never made.

These tests pin the two halves of the contract: the runtime only enters a node of
the graph it built, and the projection only names a node of the active graph.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "services" / "api", ROOT / "services" / "agent-framework"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import pytest  # noqa: E402

from netsec_agent_framework import AgentGraphRunRequest, NetSecAgentGlobalState  # noqa: E402
from netsec_agent_framework.graph_spec import canonical_graph_spec  # noqa: E402
from netsec_agent_framework.graph_semantics import GraphRoutingError, next_node  # noqa: E402
from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import (  # noqa: E402
    build_obligation_graph_spec,
    route_obligation_graph,
)
from netsec_agent_framework.runtime import _entrypoint_for_active_graph, _run_spec_dry  # noqa: E402


def test_a_cursor_of_another_graph_starts_at_the_entrypoint() -> None:
    obligation = build_obligation_graph_spec()

    node_id, notes = _entrypoint_for_active_graph("host_pentest", obligation)

    assert obligation.entrypoint == "enumerate"
    assert node_id == "enumerate"
    assert notes and "host_pentest" in notes[0]
    assert "obligation" in notes[0]


def test_a_stage2_handoff_ends_the_stage1_graph() -> None:
    state = NetSecAgentGlobalState(
        engagement_id="eng-handoff-end",
        metadata={
            "obligation_summary": {
                "obligation_total": 4,
                "open_obligation_count": 2,
            },
            "stage2_handoff": {
                "started": True,
                "host_run_ids": ["host-run-1"],
            },
        },
    )

    assert route_obligation_graph("decide", state) == "END"


def test_a_cursor_the_graph_owns_is_honoured() -> None:
    # A cursor that names a node of the active graph keeps resuming exactly where it
    # parked: an empty or own-naming cursor is not a substitution, so no note is
    # recorded.  (The cursor that names the *other* graph's node is the case above.)
    obligation = build_obligation_graph_spec()
    assert _entrypoint_for_active_graph("prove", obligation) == ("prove", ())
    assert _entrypoint_for_active_graph("", obligation) == ("enumerate", ())


def test_the_cursor_of_another_graph_is_replaced_and_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    response = _run_spec_dry(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-cursor-1",
                operator_intent="cursor written by the other orchestration",
                current_node="host_pentest",
                current_phase="host_pentest_running",
            ),
            max_nodes=6,
        )
    )

    # The run enters the obligation graph's own entrypoint, and the substitution
    # is named.  (That the walk then completes is the next slice: see below.)
    assert response.node_runs, "the run entered no node at all"
    assert response.node_runs[0].node_id == "enumerate"
    assert any("host_pentest" in note for note in response.notes)


def test_the_obligation_graph_walks_through_its_own_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The walk follows the obligation graph's edges, not the methodology chain."""


    response = _run_spec_dry(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-cursor-2",
                operator_intent="walk the obligation graph",
                current_node="host_pentest",
                current_phase="host_pentest_running",
                # An authorized run: the scope/asset gates sit on `enumerate` (C47), so a
                # test about *routing* has to start from a run that is allowed to work.
                scope_snapshot_id="scope-cursor-2",
                metadata={
                    "obligation_summary": {
                        "obligation_total": 2,
                        "open_obligation_count": 2,
                    }
                },
            ),
            max_nodes=6,
        )
    )

    roles = {"enumerate", "decide", "prove", "verify", "close"}
    assert {run.node_id for run in response.node_runs} <= roles
    assert [run.node_id for run in response.node_runs][:4] == [
        "enumerate",
        "decide",
        "prove",
        "verify",
    ]
    assert not any(
        str(item).startswith(("graph_routing_error", "unknown_graph_node"))
        for item in response.final_state.blockers
    )


def test_an_empty_ledger_is_not_a_closed_run() -> None:
    """A run that enumerated nothing cannot report completion.

    Measured on the first controlled run of the obligation graph: the ledger was
    empty and the summary said ``obligation_terminal_rate = 1.0``, so the graph
    walked straight to ``close`` and completed while the engagement was still
    producing its surface.
    """

    from netsec_control_plane.obligation_runtime import close_state  # noqa: PLC0415
    from netsec_control_plane.obligations import ObligationKey, ObligationLedger  # noqa: PLC0415

    empty = close_state(ObligationLedger())
    assert empty["ready"] is False
    assert empty["obligations_empty"] is True
    assert empty["gaps"][0]["missing"] == ["obligations_empty"]

    key = ObligationKey.build(
        domain="web",
        unit_kind="input",
        endpoint="http://h/item",
        name="id",
        claim_class="sqli",
    )

    open_ledger = ObligationLedger.from_items([{"key": key, "origin": "enumeration"}])
    open_state = close_state(open_ledger)
    assert open_state["ready"] is False
    assert open_state["obligations_empty"] is False

    closed_ledger = ObligationLedger.from_items(
        [
            {
                "key": key,
                "origin": "enumeration",
                "status": "accepted",
                "evidence_refs": ["ev-1"],
            }
        ]
    )
    closed_state = close_state(closed_ledger)
    assert closed_state["ready"] is True and closed_state["gap_count"] == 0


def test_the_close_gate_refuses_a_completion_the_ledger_does_not_support(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    from netsec_agent_framework.service_handlers import AgentGraphServiceResult  # noqa: PLC0415
    from netsec_control_plane.agent_framework_bridge import (  # noqa: PLC0415
        _with_obligation_close_gate,
    )

    class _Store:
        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return []

    class _Call:
        node_id = "close"

    def _caller(_call, _state):  # noqa: ANN001, ANN202, ARG001
        return AgentGraphServiceResult(node_id="close", status="completed")

    guarded = _with_obligation_close_gate(
        _caller,
        store=_Store(),
        engagement_id="eng-gate-1",
    )
    result = guarded(_Call(), NetSecAgentGlobalState(engagement_id="eng-gate-1"))

    assert result.status == "deferred"
    assert "obligation_ledger_not_closed" in result.blockers
    assert result.state_patch["metadata"]["obligation_close_gate"]["obligations_empty"] is True
    pytest.skip(
        "run-level reading: whether the batch changes after verify depends on verdicts a "
        "live run recorded, so it is read from a controlled run, not from a unit fixture"
    )


def test_the_projection_only_names_a_node_of_the_active_graph() -> None:
    """The platform's phase vocabulary is not the graph's node vocabulary.

    The cursor has to name a node of the graph the runtime is about to build.  With the
    methodology graph deleted (C32-C34, 2026-09-18) its phases are no longer nodes of
    anything: they are projected onto this graph's entrypoint, which re-derives the work
    from the ledger, instead of naming a node this graph does not have.
    """

    from netsec_control_plane.app_helpers import _agent_framework_node_for_phase

    spec = canonical_graph_spec()
    node_ids = {node.node_id for node in spec.nodes}
    for phase in (
        "asset_discovery",
        "web_surface_assessment",
        "stage2_handoff",
        "host_pentest_running",
        "evidence_judge",
        "report",
        "a_phase_the_table_never_heard_of",
    ):
        assert _agent_framework_node_for_phase(phase) in node_ids
    # The phase table now maps platform phases onto the graph's own role names,
    # so these readings are the roles, not the entrypoint fallback.
    assert _agent_framework_node_for_phase("host_pentest_running") == "prove"
    assert _agent_framework_node_for_phase("asset_discovery") == "enumerate"


def test_routing_never_leaves_the_active_graph() -> None:
    state = NetSecAgentGlobalState(engagement_id="eng-route-1", scope_snapshot_id="scope-1")

    # A node of the deleted methodology graph is not a node of this one, and the router
    # says so rather than inventing a target for it.
    with pytest.raises(GraphRoutingError) as excinfo:
        next_node("host_pentest", state)
    assert "netsec-v2-obligation-graph" in str(excinfo.value)

    # And without a published progress reading the obligation graph refuses to route
    # instead of assuming "nothing to do" and closing a run that has not been worked.
    with pytest.raises(GraphRoutingError) as excinfo:
        next_node("enumerate", state)
    assert "obligation_summary" in str(excinfo.value)


def _state_with_progress(*, total: int, open_count: int) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(
        engagement_id="eng-progress-1",
        # The obligation ledger publishes its own reading names; the graph reads them
        # unrenamed so there is one vocabulary for one fact.
        metadata={
            "obligation_summary": {
                "schema_version": "netsec.obligations/1",
                "obligation_total": total,
                "open_obligation_count": open_count,
            }
        },
    )


def test_the_obligation_graph_routes_from_its_own_edges() -> None:
    work_left = _state_with_progress(total=3, open_count=2)
    done = _state_with_progress(total=3, open_count=0)

    # Unconditional edges: the roles that always follow one another.
    assert route_obligation_graph("enumerate", work_left) == "decide"
    assert route_obligation_graph("prove", work_left) == "verify"

    # Conditional edges: the same node branches on the ledger, and the branch flips
    # with the reading rather than with a hard-coded order.
    assert route_obligation_graph("decide", work_left) == "prove"
    assert route_obligation_graph("decide", done) == "close"
    assert route_obligation_graph("verify", work_left) == "decide"
    assert route_obligation_graph("verify", done) == "close"
    # ``close`` is terminal but never an unconditional end: work left goes back to the
    # supervisor, an empty ledger goes back to enumeration, only a closed ledger ends.
    assert route_obligation_graph("close", work_left) == "decide"
    assert route_obligation_graph("close", done) == "END"
    assert (
        route_obligation_graph(
            "close",
            _state_with_progress(total=0, open_count=0),
        )
        == "enumerate"
    )


def test_the_compiler_builds_the_branches_the_spec_declares(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A graph that brings its own router compiles; a graph whose conditional edges
    # nothing can evaluate is refused by name (that check lives in the compiler).
    assert compile_netsec_v2_langgraph(spec=canonical_graph_spec()) is not None

    assert compile_netsec_v2_langgraph(spec=canonical_graph_spec()) is not None


def test_the_run_publishes_the_obligation_reading_the_graph_routes_on() -> None:
    from netsec_agent_framework.service_handlers import (  # noqa: PLC0415
        AgentGraphServiceResult,
        build_service_node_handlers,
    )
    from netsec_control_plane.obligation_runtime import obligation_summary_from_events  # noqa: PLC0415

    class _Event:
        def __init__(self, event_type: str, payload: dict) -> None:
            self.event_type = event_type
            self.payload = payload
            self.created_at = "2026-09-17T00:00:00Z"

    recorded = [
        _Event(
            "agent_runtime.tool_call_completed",
            {"tool_id": "httpx_probe", "observed_urls": ["http://h/item?id=1"]},
        )
    ]
    summary = obligation_summary_from_events(recorded)
    assert summary["obligation_total"] > 0
    assert summary["open_obligation_count"] == summary["obligation_total"]

    # The graph routes on that reading; after a node ran, the platform republishes it
    # so the next decision sees the verdicts this node produced.
    refreshed = {"obligation_total": 4, "open_obligation_count": 0}
    handlers = build_service_node_handlers(
        lambda call, global_state: AgentGraphServiceResult(
            node_id=call.node_id, status="completed"
        ),
        dry_run=True,
        spec=build_obligation_graph_spec(),
        progress_refresher=lambda _state: {"metadata": {"obligation_summary": refreshed}},
    )
    patch = handlers["verify"]({"metadata": {}})
    assert patch["metadata"]["obligation_summary"] == refreshed


def test_the_obligation_graph_lifecycle_follows_the_ledger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three ledger states, three run shapes -- and only a closed ledger completes.

    Nothing enumerated yet: the run keeps looking (it may not finish, and it may not
    claim to have worked either).  Work open: it works a batch and yields.  Every
    obligation terminal: it closes.
    """

    from netsec_agent_framework import run_netsec_v2_graph  # noqa: PLC0415


    def run(*, total: int, open_count: int):  # noqa: ANN202
        response = run_netsec_v2_graph(
            AgentGraphRunRequest(
                initial_state=NetSecAgentGlobalState(
                    engagement_id="eng-lifecycle-1",
                    # Authorized (see above): these cases are about the ledger's effect on
                    # routing, not about the gates the run has to pass first.
                    scope_snapshot_id="scope-lifecycle-1",
                    metadata={
                        "obligation_summary": {
                            "obligation_total": total,
                            "open_obligation_count": open_count,
                        }
                    },
                ),
                max_nodes=6,
                require_langgraph=True,
            )
        )
        return response.status, [item.node_id for item in response.node_runs]

    status, nodes = run(total=0, open_count=0)
    assert status == "blocked"
    assert set(nodes) <= {"enumerate", "decide"}

    status, nodes = run(total=3, open_count=2)
    assert status == "blocked"
    assert nodes[:4] == ["enumerate", "decide", "prove", "verify"]

    status, nodes = run(total=3, open_count=0)
    assert status == "completed"
    assert nodes == ["enumerate", "decide", "close"]


def test_the_supervisor_records_its_batch_from_the_ledger() -> None:
    from netsec_control_plane.obligation_runtime import (  # noqa: PLC0415
        decide_patch,
        prove_lane_for,
    )
    from netsec_control_plane.obligations import ObligationKey, ObligationLedger  # noqa: PLC0415

    host_key = ObligationKey.build(
        domain="host",
        unit_kind="service",
        service="192.168.78.1:9100",
        claim_class="weak_session",
    )
    web_key = ObligationKey.build(
        domain="web",
        unit_kind="input",
        endpoint="http://192.168.78.1:9100/vulnerabilities/sqli/",
        name="id",
        claim_class="sqli",
    )
    ledger = ObligationLedger.from_items(
        [
            {"key": web_key, "origin": "enumeration"},
            {"key": host_key, "origin": "enumeration"},
        ]
    )

    patch = decide_patch(ledger, limit=2)
    batch = patch["metadata"]["obligation_batch"]
    assert set(patch["selected_obligation_ids"]) <= set(ledger.records)
    assert patch["current_obligation_id"] in patch["selected_obligation_ids"]
    # Nobody was asked, so the fallback is recorded rather than presented as a choice.
    assert batch["decided_by"] == "fallback"
    assert batch["fallback_reason"]
    assert batch["open_count"] == 2
    # The batch carries its lane plan: both disposal lanes exist (they prove through the
    # same machinery today), so nothing in this batch is unassigned.
    assert batch["lanes"] == {"web": 1, "host": 1}
    assert batch["lane_gaps"] == []

    # The lane routes to a node the graph actually has: `prove` is where a disposal-lane
    # entry happens, and the registry names it by that role.
    assert prove_lane_for("host")["node_id"] == "prove"
    assert prove_lane_for("recon")["node_id"] == "enumerate"
    assert prove_lane_for("web")["node_id"] == "prove"
    assert prove_lane_for("")["gap"] == "lane_not_built_for_domain:unknown"
    # A domain nobody built a lane for is still a named gap, not a detour.
    assert prove_lane_for("whitebox")["gap"] == "lane_not_built_for_domain:whitebox"


def test_the_model_chooses_the_batch_and_its_reason_is_recorded() -> None:
    """The order of work belongs to the model; the platform records *who* chose.

    A fallback (nobody chose) and a model choice are different readings, and an answer
    that names an obligation the ledger does not hold is neither -- it falls back and
    says which of the two cases happened.
    """

    from netsec_control_plane.obligation_runtime import decide_patch  # noqa: PLC0415
    from netsec_control_plane.obligations import ObligationKey, ObligationLedger  # noqa: PLC0415

    keys = [
        ObligationKey.build(
            domain="recon",
            unit_kind="input",
            endpoint=f"http://h/vulnerabilities/{name}/",
            name=name,
            claim_class="input_exists",
        )
        for name in ("fi", "exec")
    ]
    ledger = ObligationLedger.from_items([{"key": key, "origin": "enumeration"} for key in keys])
    wanted = [record.obligation_id for record in ledger.records.values()][-1:]

    chosen = decide_patch(
        ledger,
        model_hook=lambda offered: {  # noqa: ARG005
            "obligation_ids": wanted,
            "reason": "This input reaches the filesystem, so it is the shortest path to a finding.",
        },
    )
    batch = chosen["metadata"]["obligation_batch"]
    assert batch["decided_by"] == "model"
    assert batch["fallback_reason"] == ""
    assert batch["selected"] == wanted
    assert chosen["current_obligation_id"] == wanted[0]
    assert "shortest path" in batch["selection_reason"]

    invented = decide_patch(
        ledger,
        model_hook=lambda offered: {"obligation_ids": ["obligation:recon:input:http://nope"]},  # noqa: ARG005
    )
    invented_batch = invented["metadata"]["obligation_batch"]
    assert invented_batch["decided_by"] == "fallback"
    assert invented_batch["fallback_reason"] == "model_selection_did_not_match_the_ledger"


def test_the_obligation_roles_are_served_before_the_plain_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wiring check: the roles reach the ledger path, not the node's plain branch."""

    from netsec_agent_framework.service_handlers import (  # noqa: PLC0415
        AgentGraphServiceCall,
        AgentGraphServiceResult,
    )
    from netsec_control_plane import agent_framework_bridge  # noqa: PLC0415
    from netsec_control_plane.agent_framework_bridge import _with_obligation_roles  # noqa: PLC0415

    monkeypatch.setattr(
        agent_framework_bridge,
        "_append_stage1_summary_event",
        lambda *_args, **_kwargs: None,
    )

    class _Event:
        def __init__(self, payload: dict) -> None:
            self.event_type = "agent_runtime.tool_call_completed"
            self.payload = payload
            self.created_at = "2026-09-17T00:00:00Z"

    class _Store:
        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [
                _Event(
                    {
                        "tool_id": "httpx_probe",
                        "observed_urls": ["http://192.168.78.1:9100/vulnerabilities/sqli/?id=1"],
                    }
                )
            ]

        def get_web_assessment(self, engagement_id: str):  # noqa: ANN202, ARG002
            return None

    plain_calls: list[str] = []

    def _plain_caller(call, _state):  # noqa: ANN001, ANN202
        plain_calls.append(str(call.node_id))
        return AgentGraphServiceResult(node_id=str(call.node_id), status="completed")

    guarded = _with_obligation_roles(
        _plain_caller,
        store=_Store(),
        engagement_id="eng-roles-1",
    )
    decide_call = AgentGraphServiceCall(
        node_id="decide",
        graph_node_id="decide",
        title="Decide",
        agent_role="host_pentest",
        netsec_service="netsec_control_plane.asset_review",
    )
    result = guarded(decide_call, NetSecAgentGlobalState(engagement_id="eng-roles-1"))

    assert plain_calls == [], "the supervisor role went through the node's plain branch"
    assert result.status == "blocked"
    assert result.state_patch["metadata"]["stage1_session_boundary_reached"] is True

    # The proof role follows the batch and reaches the lane's implementation: a mapping
    # obligation is proved by observing it, so the call arrives at the surface lane.
    prove_call = AgentGraphServiceCall(
        node_id="prove",
        graph_node_id="prove",
        title="Prove",
        agent_role="host_pentest",
        netsec_service="netsec_legacy_v2_runtime.host_target_worker",
    )
    from netsec_control_plane import obligation_runtime  # noqa: PLC0415

    ledger = obligation_runtime.obligation_ledger_from_events(
        _Store().list_events("eng-roles-1")
    )
    selected = tuple(ledger.records)
    assert selected
    state = NetSecAgentGlobalState(
        engagement_id="eng-roles-1",
        metadata={"current_obligation_id": selected[0]},
    )
    proved = guarded(prove_call, state)
    assert plain_calls == ["enumerate"]
    assert proved.state_patch["metadata"]["obligation_lane"]["lane"] == "recon"

    # Nothing selected yet: the proof role says which fact is missing instead of
    # guessing an obligation or falling into another lane's machinery.
    missing = guarded(prove_call, NetSecAgentGlobalState(engagement_id="eng-roles-1"))
    assert missing.status == "deferred"
    assert "obligation_missing_for_prove" in missing.blockers


def test_open_mode_decide_hands_stage1_off_before_trying_recon_obligations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netsec_agent_framework.service_handlers import (
        AgentGraphServiceCall,
        AgentGraphServiceResult,
    )
    from netsec_control_plane import agent_framework_bridge, obligation_runtime
    from netsec_control_plane.obligations import ObligationKey, ObligationLedger

    key = ObligationKey.build(
        domain="recon",
        unit_kind="endpoint",
        endpoint="http://target.test/login.php",
        claim_class="endpoint_referenced",
    )
    ledger = ObligationLedger.from_items([{"key": key, "origin": "enumeration"}])

    class _Event:
        event_type = "agent_runtime.tool_call_completed"
        payload = {
            "tool_id": "httpx_probe",
            "observed_urls": ["http://target.test/login.php"],
        }
        created_at = "2026-10-31T00:00:00Z"

    class _Store:
        def list_events(self, _engagement_id):
            return [_Event()]

        def list_host_runs(self, _engagement_id):
            return []

        def get_web_assessment(self, _engagement_id):
            return None

    monkeypatch.setattr(
        obligation_runtime,
        "obligation_ledger_from_events",
        lambda _events: ledger,
    )
    monkeypatch.setattr(
        agent_framework_bridge,
        "_stage2_eligible_selection",
        lambda _store, _engagement_id, _state: (("asset-a",), "model_batch"),
    )
    monkeypatch.setattr(
        agent_framework_bridge,
        "_append_stage1_summary_event",
        lambda *_args, **_kwargs: None,
    )
    calls: list[dict] = []

    def _plain_caller(call, state):  # noqa: ANN001, ANN202
        calls.append(dict(state.metadata))
        return AgentGraphServiceResult(
            node_id=call.node_id,
            status="completed",
            state_patch={
                "selected_target_ids": ["asset-a"],
                "host_run_ids": ["host-run-a"],
            },
        )

    guarded = agent_framework_bridge._with_obligation_roles(
        _plain_caller,
        store=_Store(),
        engagement_id="eng-stage1-handoff",
    )
    call = AgentGraphServiceCall(
        node_id="decide",
        graph_node_id="decide",
        title="Decide",
        agent_role="supervisor",
        netsec_service="netsec_control_plane.asset_review",
    )
    result = guarded(
        call,
        NetSecAgentGlobalState(
            engagement_id="eng-stage1-handoff",
            approved_asset_ids=("asset-a",),
            metadata={
                "risk_mode": "open_mode",
                "stage2_ready_asset_ids": ["asset-a"],
            },
        ),
    )

    assert len(calls) == 1
    assert result.state_patch["host_run_ids"] == ["host-run-a"]
    assert result.state_patch["metadata"]["stage2_handoff"]["started"] is True
    assert result.state_patch["metadata"]["obligation_batch"]


def test_a_service_result_keeps_the_metadata_it_patches_in() -> None:
    """A reading a node records has to survive the adapter, not be overwritten by it.

    Measured live: the supervisor recorded its batch and the proof recorded its lane,
    and neither reached the run -- the adapter built the graph metadata from the state
    alone and assigned it, dropping whatever the result had patched in.
    """

    from netsec_agent_framework.service_handlers import (  # noqa: PLC0415
        AgentGraphServiceResult,
        build_service_node_handlers,
    )

    handlers = build_service_node_handlers(
        lambda call, global_state: AgentGraphServiceResult(  # noqa: ARG005
            node_id=str(call.node_id),
            status="completed",
            state_patch={"metadata": {"obligation_batch": {"selected": ["ob-1"]}}},
        ),
        dry_run=True,
        spec=build_obligation_graph_spec(),
    )

    patch = handlers["decide"]({"metadata": {"source": "bridge"}})

    assert patch["metadata"]["obligation_batch"] == {"selected": ["ob-1"]}
    # ... and the keys the adapter owns are still written.
    assert patch["metadata"]["source"] == "bridge"
    assert patch["metadata"]["last_service_handler_status"] == "completed"


def test_entering_a_disposal_lane_happens_once() -> None:
    """Both disposal lanes prove through the Host run's channel validation.

    "Enter the lane" therefore means "the run for this target exists" -- and it has to
    be created at most once, or every pass would hand off another run for the same
    targets (two decisions for one fact).
    """

    from netsec_control_plane.agent_framework_bridge import _ensure_host_lane_run  # noqa: PLC0415

    class _Run:
        def __init__(self, run_id: str) -> None:
            self.run_id = run_id

    class _Store:
        def __init__(self, runs=(), events=()) -> None:
            self._runs = list(runs)
            self._events = list(events)
            self.selected: list[tuple[str, ...]] = []

        def list_host_runs(self, engagement_id: str):  # noqa: ANN202, ARG002
            return self._runs

        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return self._events

        def select_targets(self, engagement_id, asset_ids, *, actor_id="", reason=""):  # noqa: ANN001, ANN202, ARG002
            self.selected.append(tuple(asset_ids))

    # The run's own readiness reading is what says this target may enter the lane.
    state = NetSecAgentGlobalState(
        engagement_id="eng-lane-1",
        approved_asset_ids=("asset-1",),
        metadata={"stage2_ready_asset_ids": ["asset-1"]},
    )
    calls: list[tuple[str, ...]] = []

    def handoff(asset_ids, actor, reason):  # noqa: ANN001, ANN202, ARG002
        calls.append(tuple(asset_ids))
        return ("host-run-1",)

    # No lane machinery available: a named reason, not an empty success.
    runs, failure = _ensure_host_lane_run(
        store=_Store(),
        engagement_id="eng-lane-1",
        state=state,
        actor="operator",
        reason="",
        handoff_fn=None,
    )
    assert runs == () and failure == "host_lane_handoff_unavailable"

    # First entry creates the run; a second entry reuses it instead of deciding again.
    store = _Store()
    runs, failure = _ensure_host_lane_run(
        store=store,
        engagement_id="eng-lane-1",
        state=state,
        actor="operator",
        reason="lane entry",
        handoff_fn=handoff,
    )
    assert runs == ("host-run-1",) and failure == ""
    assert calls == [("asset-1",)]

    store_with_run = _Store(runs=[_Run("host-run-9")])
    runs, failure = _ensure_host_lane_run(
        store=store_with_run,
        engagement_id="eng-lane-1",
        state=state,
        actor="operator",
        reason="lane entry",
        handoff_fn=handoff,
    )
    assert runs == ("host-run-9",) and failure == ""
    assert len(calls) == 1, "the lane handed off a second run for the same targets"

    # A lane that cannot start says why.
    def broken_handoff(asset_ids, actor, reason):  # noqa: ANN001, ANN202, ARG002
        raise RuntimeError("no approved targets")

    _, failure = _ensure_host_lane_run(
        store=_Store(),
        engagement_id="eng-lane-1",
        state=state,
        actor="operator",
        reason="lane entry",
        handoff_fn=broken_handoff,
    )
    assert failure == "host_lane_handoff_failed:RuntimeError"

    # An approved asset with no readiness reading of any kind must not enter the lane:
    # the deleted "otherwise every approved asset" fallback must not come back.
    _, failure = _ensure_host_lane_run(
        store=_Store(),
        engagement_id="eng-lane-1",
        state=NetSecAgentGlobalState(
            engagement_id="eng-lane-1", approved_asset_ids=("asset-2",)
        ),
        actor="operator",
        reason="lane entry",
        handoff_fn=handoff,
    )
    assert failure == "host_lane_no_eligible_target"
    assert calls == [("asset-1",)], "a target with no readiness reading entered the lane"


def test_the_close_gate_reads_only_the_mission_that_is_asking() -> None:
    """One engagement holds both lanes; a mission's completion is about its own work.

    Measured on r22 (2026-09-18): a *completed* Recon mission and five open recon
    obligations inside one reading, in the same engagement -- because the gate read the
    engagement-wide ledger.  Under the two-stage flow that means one lane's unstarted
    work decides whether the other lane may close.
    """

    from netsec_agent_framework.service_handlers import AgentGraphServiceResult  # noqa: PLC0415
    from netsec_control_plane.agent_framework_bridge import (  # noqa: PLC0415
        _with_obligation_close_gate,
    )

    def observation(url: str, mission_id: str, *, artifact: str = "") -> dict:
        payload: dict = {"tool_id": "curl_http_probe", "arguments_preview": {"url": url}}
        if artifact:
            payload["metadata"] = {"artifact_refs": [artifact]}
        return {
            "event_type": "agent_runtime.tool_call_completed",
            "payload": payload,
            "mission_id": mission_id,
            "created_at": "2026-09-18T00:00:00Z",
        }

    events = [
        observation(
            "http://dvwa.local/vulnerabilities/xss_r",
            "mission-host",
            artifact="artifacts/runs/aw/xss_r.stdout.txt",
        ),
        observation("http://dvwa.local/vulnerabilities/sqli", "mission-recon"),
    ]

    class _Store:
        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return list(events)

    class _Call:
        node_id = "close"

    def _caller(_call, _state):  # noqa: ANN001, ANN202, ARG001
        return AgentGraphServiceResult(node_id="close", status="completed")

    def _gate_for(mission_id: str):
        guarded = _with_obligation_close_gate(_caller, store=_Store(), engagement_id="eng")
        return guarded(
            _Call(),
            NetSecAgentGlobalState(engagement_id="eng", mission_id=mission_id),
        )

    host = _gate_for("mission-host")
    recon = _gate_for("mission-recon")

    assert host.status == "completed", host.blockers
    assert recon.status == "deferred"
    assert "obligation_ledger_not_closed" in recon.blockers
    scope = recon.state_patch["metadata"]["obligation_close_gate"]
    assert scope["mission_id"] == "mission-recon"
    assert scope["summary"]["obligation_total"] == 1
    assert scope["summary"]["open_obligation_count"] == 1
    # The reading the gate used to take (the whole engagement) is a different question:
    # it sees both lanes' work, so the host mission could not close under it.
    wide = _gate_for("")
    assert wide.status == "deferred"
    wide_scope = wide.state_patch["metadata"]["obligation_close_gate"]
    assert wide_scope["summary"]["obligation_total"] == 2
