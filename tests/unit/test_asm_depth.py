"""ASM depth invariants: plan floor/ceiling, lane routing and the depth gates."""

from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.asm_depth import (
    ASM_DEPTH_GATES,
    ASM_MAX_RUN_AGENTS,
    ASM_STAGE_NODES,
    AssetObservation,
    AsmDepthState,
    ScopeShape,
    advance_asm_depth,
    asm_run_agent_count,
    build_asm_depth_view,
    build_recon_plan,
    cidr_is_a_range,
    route_asset_lanes,
    unresolved_gates,
)


def test_asm_run_agent_count_is_capped_at_eight() -> None:
    assert asm_run_agent_count(0) == 0
    assert asm_run_agent_count(3) == 3
    assert asm_run_agent_count(8) == ASM_MAX_RUN_AGENTS
    assert asm_run_agent_count(64) == ASM_MAX_RUN_AGENTS


def test_the_depth_view_the_builder_publishes_fits_the_contract_that_carries_it() -> None:
    """The read model and its response model must agree on the key set.

    Twice now the builder grew a key the `extra="forbid"` response model did not
    declare (`depth_status`, then `redispatch_count` / `stall`), and because the route
    validates the model on the way out, `GET /engagements/{id}/asm-depth` answered 500
    for *every* engagement while the asset page showed "读取测绘深度失败"。 A key set
    check finds that class of drift in the build rather than in a live run.
    """

    from netsec_control_plane.app_models import AsmDepthViewResponse

    view = build_asm_depth_view(engagement_id="eng-depth-contract", events=())
    published = set(view)
    declared = set(AsmDepthViewResponse.model_fields)

    assert published <= declared, f"builder publishes keys the response model refuses: {sorted(published - declared)}"
    # Non-vacuity: the check is only meaningful because the builder does publish keys.
    assert published


def test_single_url_stays_direct_and_skips_asn_expansion() -> None:
    plan = build_recon_plan(ScopeShape(has_url=True, amount=1))
    assert plan.intensity == "direct"
    assert plan.lanes_required == ("web",)
    assert "asn_cidr_expansion" not in plan.channels_required
    assert "active_subdomain_bruteforce" not in plan.channels_required


def test_direct_url_scope_marks_ownership_check_not_applicable() -> None:
    plan = build_recon_plan(ScopeShape(has_url=True, amount=1))
    asset = SimpleNamespace(
        asset_id="asset-url",
        asset_type="url",
        value="http://127.0.0.1:9100/",
    )

    view = build_asm_depth_view(
        engagement_id="eng-direct-url",
        events=(),
        assets=(asset,),
        plan=plan,
    )

    assert view["ownership"][0]["status"] == "not_applicable"
    assert view["ownership"][0]["criteria_code"] == "ownership_not_applicable"


def test_domain_scope_forces_at_least_standard_ownership() -> None:
    plan = build_recon_plan(ScopeShape(has_domain=True, amount=1), requested_intensity="direct")
    assert plan.intensity == "standard"
    assert plan.floor_intensity == "standard"
    assert "dns_ownership" in plan.channels_required
    assert "asn_cidr_expansion" not in plan.channels_required


def test_organisation_scope_forces_deep() -> None:
    plan = build_recon_plan(ScopeShape(has_domain=True, has_asn_or_org=True, amount=12))
    assert plan.intensity == "deep"
    assert "org_asn" in plan.lanes_required
    assert "asn_cidr_expansion" in plan.channels_required
    assert plan.max_run_agents == ASM_MAX_RUN_AGENTS


def test_single_host_cidr_is_not_a_range() -> None:
    # A one-host scope often carries the target as ip/32; reading that as "an
    # organisation" forced the deepest plan and the ASN lane for a lab URL.
    assert cidr_is_a_range("192.168.78.1/32") is False
    assert cidr_is_a_range("192.168.78.1") is False
    assert cidr_is_a_range("10.0.0.0/24") is True
    single_host = build_recon_plan(ScopeShape(has_url=True, amount=1))
    assert single_host.intensity == "direct"
    assert single_host.lanes_required == ("web",)


def test_intensity_floor_is_monotonic_in_scope_strength() -> None:
    """A stronger scope shape may never produce a weaker intensity."""

    shapes = [
        ScopeShape(has_url=True, amount=1),
        ScopeShape(has_domain=True, amount=1),
        ScopeShape(has_domain=True, has_ip=True, amount=5),
        ScopeShape(has_cidr=True, amount=20),
        ScopeShape(has_asn_or_org=True, amount=50),
    ]
    rank = {"direct": 0, "standard": 1, "deep": 2}
    intensities = []
    for shape in shapes:
        # Even a model that always asks for the shallowest plan cannot go below
        # the floor.
        plan = build_recon_plan(shape, requested_intensity="direct")
        intensities.append(rank[plan.intensity])
    assert intensities == sorted(intensities), f"intensity regressed for stronger scope: {intensities}"


def test_every_skipped_channel_carries_a_reason() -> None:
    plan = build_recon_plan(ScopeShape(has_url=True, amount=1))
    assert plan.channels_skipped, "a direct single-URL plan must record what it skipped"
    for skipped in plan.channels_skipped:
        assert skipped.reason.strip(), f"channel {skipped.channel} was skipped without a reason"


def test_ceiling_never_expands_beyond_the_authorised_shape() -> None:
    # A URL-only scope must not gain organisation/ASN or cloud lanes even if the
    # plan is asked to go deep.
    plan = build_recon_plan(ScopeShape(has_url=True, amount=1), requested_intensity="deep")
    assert "org_asn" not in plan.lanes_required
    assert "cloud_cdn" not in plan.lanes_required
    assert "asn_cidr_expansion" not in plan.channels_required


def test_lane_routing_splits_by_asset_class() -> None:
    routing = route_asset_lanes(
        [
            AssetObservation("a-domain", "www.example.test", "subdomain", http_responded=True),
            AssetObservation("a-ip", "192.0.2.10", "ip", http_responded=None, open_ports=(22, 25)),
            AssetObservation("a-url", "https://example.test/app", "url", http_responded=True),
        ]
    )
    assert "a-domain" in routing.assignments["domain"]
    assert "a-domain" in routing.assignments["web"]
    assert "a-ip" in routing.assignments["service_port"]
    # A bare IP with no Web response must not be probed as a Web asset.
    assert "a-ip" not in routing.assignments.get("web", ())
    assert "a-url" in routing.assignments["web"]


def test_cdn_verdict_adds_the_cloud_lane() -> None:
    routing = route_asset_lanes(
        [AssetObservation("edge", "cdn.example.test", "subdomain", http_responded=True, cdn_detected=True)]
    )
    assert "edge" in routing.assignments["cloud_cdn"]


def test_no_response_asset_is_recorded_and_kept_out_of_the_web_lane() -> None:
    routing = route_asset_lanes(
        [
            AssetObservation("dead", "dead.example.test", "subdomain", http_responded=False),
            AssetObservation("unresolved", "nx.example.test", "subdomain", resolved=False),
        ]
    )
    assert set(routing.no_response) == {"dead", "unresolved"}
    assert "web" not in routing.assignments or set(routing.assignments["web"]).isdisjoint(
        {"dead", "unresolved"}
    )
    assert routing.criteria["dead"], "the classification criterion must be recorded"


def test_state_machine_records_evidence_or_explicit_skip_per_gate() -> None:
    state = AsmDepthState(engagement_id="eng-test", intensity="standard")
    assert state.node == ASM_STAGE_NODES[0]

    state = advance_asm_depth(state)  # asset_classification
    state = advance_asm_depth(state, lane_results=None)  # lane_routing
    state = advance_asm_depth(state, lane_results={"web": {"assets": ["a1"]}})  # lane_execution
    state = advance_asm_depth(state, ownership_evidence=("evidence://rdap/1",))  # ownership gate
    state = advance_asm_depth(state, version_skip_reason="no version assertion carried an artifact")  # exposure gate
    state = advance_asm_depth(state)  # hypothesis gate, nothing produced

    for gate in ASM_DEPTH_GATES:
        record = state.gate(gate)
        assert record is not None, f"gate {gate} left no record"
        if record.status == "skipped":
            assert record.reason.strip(), f"gate {gate} skipped without a reason"
        else:
            assert record.evidence_refs, f"gate {gate} claims evidence without any ref"

    assert state.gate("ownership_boundary").status == "evidence"
    assert state.gate("exposure_modeling").status == "skipped"
    assert unresolved_gates(state) == ()
    # The machine reached its last node, but two gates produced no evidence.
    # "Complete" is the verdict the operator reads, so it must reflect that
    # instead of merely counting nodes (a recorded run reported complete=True
    # with a skipped gate and a blocked worker).
    assert state.depth_status == "partial"
    assert state.complete is False
    assert set(state.gates_without_evidence) == {"exposure_modeling", "hypothesis_authoring"}


def test_state_machine_is_complete_only_when_every_gate_carries_evidence() -> None:
    state = AsmDepthState(engagement_id="eng-test", intensity="standard")
    state = advance_asm_depth(state)
    state = advance_asm_depth(state, lane_results=None)
    state = advance_asm_depth(state, lane_results={"web": {"assets": ["a1"]}})
    state = advance_asm_depth(state, ownership_evidence=("evidence://rdap/1",))
    state = advance_asm_depth(state, version_evidence=("evidence://httpx/1",))
    state = advance_asm_depth(state, hypotheses=[{"target_binding": "https://example.test/", "claim": "c"}])

    assert state.depth_status == "complete"
    assert state.complete is True
    assert state.gates_without_evidence == ()


def test_hypotheses_are_tagged_with_asm_origin() -> None:
    state = AsmDepthState(engagement_id="eng-test")
    state = state.model_copy(update={"node": "hypothesis_authoring"})
    state = advance_asm_depth(
        state,
        hypotheses=[{"target_binding": "https://example.test/login", "claim": "weak auth surface"}],
    )
    assert state.hypotheses and state.hypotheses[0]["origin"] == "asm"


class _DurableEvent:
    """A stored event row: the content sits one level inside ``payload`` (F48)."""

    def __init__(self, event_type: str, inner: dict) -> None:
        self.event_type = event_type
        self.payload = {"schema_version": "netsec.agent_event/1", "payload": inner}


def test_the_depth_view_reads_the_envelope_a_real_run_writes() -> None:
    """F48: the panel said "no run-agent" for a run that had advanced twice."""

    state = AsmDepthState(engagement_id="eng-1", intensity="direct", lanes_required=("web",))
    state = advance_asm_depth(state, lane_results={"web": {"assets": ["a1"]}})
    advance = {
        "schema_version": "netsec.asm_depth_state/1",
        "engagement_id": "eng-1",
        "from_node": "asset_classification",
        "to_node": state.node,
        "trigger": "production graph run reached the ASM depth node",
        "state": state.model_dump(mode="json"),
        "recon_plan": build_recon_plan(ScopeShape(has_url=True, amount=1)).model_dump(mode="json"),
    }
    view = build_asm_depth_view(
        engagement_id="eng-1",
        events=(_DurableEvent("asm_depth.state_advanced", advance),),
    )
    assert view["node"] == state.node, view["warnings"]
    assert view["node"] == "lane_routing"
    assert view["intensity"] == "direct"
    assert view["lanes_required"] == ["web"]
    assert not any("no ASM depth run-agent" in warning for warning in view["warnings"])


def test_a_stopped_ladder_names_who_stopped_it() -> None:
    """F49: r21's view said "in_progress" for a run whose run-agent was released."""

    state = AsmDepthState(engagement_id="eng-1", intensity="direct", lanes_required=("web",))
    state = advance_asm_depth(state, lane_results={})
    advance = {
        "schema_version": "netsec.asm_depth_state/1",
        "engagement_id": "eng-1",
        "from_node": "asset_classification",
        "to_node": state.node,
        "claims_since_last_advance": 3,
        "state": state.model_dump(mode="json"),
    }
    released = {
        "schema_version": "netsec.agent_runtime_task_released/1",
        "task_id": "asm-depth-run-agent::eng-1",
        "status": "completed",
        "reason": "claim finished",
    }
    view = build_asm_depth_view(
        engagement_id="eng-1",
        events=(
            _DurableEvent("asm_depth.state_advanced", advance),
            _DurableEvent("agent_runtime.task_released", released),
        ),
    )
    assert view["stall"]["reason_code"] == "run_agent_stopped_before_the_gates"
    assert view["stall"]["node"] == state.node
    assert view["stall"]["run_agent_status"] == "completed"
    assert any("stalled" in warning for warning in view["warnings"])
    # F50: no rung may stay "pending" for a run that is over -- each un-walked
    # rung is presented with the reason, while the recorded state stays untouched
    # (a "skipped" record would claim we looked and decided).
    assert [gate["status"] for gate in view["gates"]] == ["skipped"] * len(ASM_DEPTH_GATES)
    assert {gate["reason_code"] for gate in view["gates"]} == {"run_ended_before_rung"}
    # C.47: the platform's own sentence left the payload -- the code is what the console
    # words, and the fact it needed (who released the run-agent) travels beside it.
    assert all(not str(gate.get("reason") or "") for gate in view["gates"])
    assert {gate["detail"].get("run_agent_status") for gate in view["gates"]} == {"completed"}
    assert all(record.status != "skipped" for record in state.gates), "state must stay as recorded"

    # A run-agent that is still holding a lease is not a stall.
    live = build_asm_depth_view(
        engagement_id="eng-1",
        events=(
            _DurableEvent("asm_depth.state_advanced", advance),
            _DurableEvent(
                "agent_runtime.task_created",
                {"task": {"task_id": "asm-depth-run-agent::eng-1", "status": "ready"}},
            ),
        ),
    )
    assert live["stall"] == {}
    assert not any("stalled" in warning for warning in live["warnings"])
    # A run that is still going keeps the honest "not reached yet".
    assert [gate["status"] for gate in live["gates"]] == ["pending"] * len(ASM_DEPTH_GATES)


def test_unresolved_gates_flags_a_silent_skip() -> None:
    state = AsmDepthState(engagement_id="eng-test", node="hypothesis_authoring")
    state = advance_asm_depth(state)  # records the hypothesis gate
    broken = state.model_copy(update={"complete": True})
    # ownership/exposure gates were never reached, but the machine claims to be
    # complete -- that has to be reported, not ignored.
    assert set(unresolved_gates(broken)) == {"ownership_boundary", "exposure_modeling"}
