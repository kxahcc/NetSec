"""ASM run-agent invariants: one durable task, Host-style reuse, real handoff.

The ASM depth node materializes exactly ONE persistent run-agent per
engagement; its internal state machine advances one node per completed claim.
These tests pin the identity/selection invariants and the shape of the
ASM->Host handoff artefact.
"""

from __future__ import annotations

from datetime import datetime, timezone

from netsec_control_plane.asm_depth import (
    ASM_RUN_AGENT_METADATA_FLAG,
    ASM_RUN_AGENT_SOURCE,
    AsmDepthState,
    ReconPlan,
    asm_depth_task_metadata,
    asm_run_agent_task_id,
    build_recon_plan,
    claimable_asm_run_agent_tasks,
    hypotheses_from_findings,
    select_asm_run_agent_tasks,
    ScopeShape,
)


class _Task:
    """Minimal stand-in for AgentRuntimeTask (duck-typed by the selectors)."""

    def __init__(
        self,
        task_id: str,
        *,
        status: str = "ready",
        priority: int = 100,
        flag: bool = True,
        created_at: datetime | None = None,
        lease: object | None = None,
    ):
        self.task_id = task_id
        self.status = status
        self.priority = priority
        self.created_at = created_at or datetime.now(timezone.utc)
        self.lease = lease
        self.metadata = {ASM_RUN_AGENT_METADATA_FLAG: flag} if flag else {}


class _Lease:
    def __init__(self, status: str = "active"):
        self.status = status


class _Finding:
    def __init__(self, **overrides):
        self.finding_id = overrides.get("finding_id", "f-1")
        self.title = overrides.get("title", "exposed admin interface")
        self.category = overrides.get("category", "information_disclosure")
        self.severity_signal = overrides.get("severity_signal", "medium")
        self.stage_cap = overrides.get("stage_cap", "l3_candidate")
        self.channel_type = overrides.get("channel_type", "http")
        self.url = overrides.get("url", "https://example.test/admin")
        self.param = overrides.get("param", "")
        self.evidence_refs = overrides.get("evidence_refs", ())
        self.validation_plan = overrides.get(
            "validation_plan", {"tool": "curl_http_probe", "notes": "a bounded request returns the admin page"}
        )


def test_run_agent_task_id_is_stable_per_engagement() -> None:
    first = asm_run_agent_task_id("eng-1")
    second = asm_run_agent_task_id("eng-1")
    assert first == second
    assert first != asm_run_agent_task_id("eng-2")


def test_only_tasks_with_the_run_agent_flag_are_selected() -> None:
    tasks = (_Task("a"), _Task("b", flag=False), _Task("c"))
    selected = select_asm_run_agent_tasks(tasks)
    assert [task.task_id for task in selected] == ["a", "c"]


def test_materialization_converges_on_a_single_claimable_task() -> None:
    # Same stable id twice (as concurrent materializations would produce) plus
    # one unrelated stage-1 task: only the run-agent is claimable, and the
    # selection is deterministic so a second materialization reuses it.
    stable_id = asm_run_agent_task_id("eng-1")
    tasks = (_Task(stable_id), _Task("web-surface-other", flag=False))
    claimable = claimable_asm_run_agent_tasks(tasks)
    assert len(claimable) == 1
    assert claimable[0].task_id == stable_id
    # A completed run-agent is no longer claimable -- the run is finished, not
    # re-queued forever.
    assert claimable_asm_run_agent_tasks((_Task(stable_id, status="completed"),)) == ()


def test_only_the_newest_generation_stays_claimable() -> None:
    """A repair branch inherits the flag; only the newest may be claimable."""

    from netsec_control_plane.asm_depth import (
        claimable_asm_run_agent_conflicts,
        select_asm_run_agent_generation,
        superseded_asm_run_agent_tasks,
    )

    older = _Task("asm-depth-run-agent::eng-1", created_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    newer = _Task(
        "retry.web_asset_intelligence.web_surface.abcd",
        created_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    tasks = (older, newer)
    assert select_asm_run_agent_generation(tasks) is newer
    assert superseded_asm_run_agent_tasks(tasks) == (older,)
    assert claimable_asm_run_agent_conflicts(tasks) == (older,)


def test_a_leased_generation_is_left_to_the_repair_path() -> None:
    from netsec_control_plane.asm_depth import claimable_asm_run_agent_conflicts

    leased = _Task(
        "asm-depth-run-agent::eng-1",
        status="running",
        lease=_Lease("active"),
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    newer = _Task(
        "retry.web_asset_intelligence.web_surface.abcd",
        created_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    # The leased task must not be cancelled underneath a live worker.
    assert claimable_asm_run_agent_conflicts((leased, newer)) == ()


def test_superseded_generations_are_not_the_authoritative_one() -> None:
    from netsec_control_plane.asm_depth import select_asm_run_agent_generation

    cancelled = _Task(
        "asm-depth-run-agent::eng-1",
        status="cancelled",
        created_at=datetime(2026, 1, 3, tzinfo=timezone.utc),
    )
    live = _Task("retry.web_asset_intelligence.web_surface.abcd", status="ready")
    assert select_asm_run_agent_generation((cancelled, live)) is live


def test_an_expired_lease_does_not_freeze_the_state_machine() -> None:
    """A crashed worker leaves status=active behind; the machine must move on."""

    from datetime import timedelta

    from netsec_control_plane.asm_depth import lease_is_live

    now = datetime(2026, 9, 13, 10, 0, tzinfo=timezone.utc)
    live_lease = type(
        "_L", (), {"status": "active", "expires_at": now + timedelta(minutes=5)}
    )()
    stale_lease = type(
        "_L", (), {"status": "active", "expires_at": now - timedelta(minutes=5)}
    )()
    released = type("_L", (), {"status": "released", "expires_at": now + timedelta(minutes=5)})()

    assert lease_is_live(live_lease, now=now) is True
    assert lease_is_live(stale_lease, now=now) is False
    assert lease_is_live(released, now=now) is False
    assert lease_is_live(None, now=now) is False
    # An ISO string (as it arrives over the API) is parsed the same way.
    iso = type("_L", (), {"status": "active", "expires_at": "2026-09-13T09:15:12.315469Z"})()
    assert lease_is_live(iso, now=now) is False
    assert lease_is_live(iso, now=datetime(2026, 9, 13, 9, 0, tzinfo=timezone.utc)) is True


def test_task_metadata_carries_plan_lanes_and_gate_records() -> None:
    plan: ReconPlan = build_recon_plan(ScopeShape(has_domain=True, amount=3))
    state = AsmDepthState(
        engagement_id="eng-1",
        intensity=plan.intensity,
        lanes_required=plan.lanes_required,
    )
    metadata = asm_depth_task_metadata(state, plan)
    assert metadata[ASM_RUN_AGENT_METADATA_FLAG] is True
    assert metadata["source"] == ASM_RUN_AGENT_SOURCE
    assert metadata["asm_depth_node"] == "asset_classification"
    assert metadata["asm_depth_intensity"] == plan.intensity
    assert metadata["asm_depth_lanes"] == list(plan.lanes_required)
    assert metadata["recon_plan"]["max_run_agents"] == 3
    assert metadata["asm_depth_gates"] == []


def test_state_machine_can_be_rebuilt_from_task_metadata() -> None:
    """The initial state exists only on the task, so the rebuild must work."""

    from netsec_control_plane.asm_depth import (
        ASM_STAGE_NODES,
        asm_depth_state_from_task_metadata,
    )

    plan = build_recon_plan(ScopeShape(has_url=True, amount=2))
    state = AsmDepthState(engagement_id="eng-1", intensity=plan.intensity, lanes_required=plan.lanes_required)
    metadata = asm_depth_task_metadata(state, plan)
    rebuilt = asm_depth_state_from_task_metadata(metadata, engagement_id="eng-1", plan=plan)
    assert rebuilt is not None
    assert rebuilt.node == ASM_STAGE_NODES[0]
    assert rebuilt.intensity == plan.intensity
    assert rebuilt.lanes_required == plan.lanes_required
    # A non-run-agent metadata blob is not a state source.
    assert asm_depth_state_from_task_metadata({"foo": "bar"}) is None


def test_run_agent_cap_follows_min_of_assets_and_eight() -> None:
    assert build_recon_plan(ScopeShape(has_domain=True, amount=3)).max_run_agents == 3
    assert build_recon_plan(ScopeShape(has_domain=True, amount=40)).max_run_agents == 8


def test_hypotheses_from_findings_validate_against_the_shared_contract() -> None:
    from netsec_v2_contracts.models import Hypothesis

    hypotheses = hypotheses_from_findings([_Finding(), _Finding(finding_id="f-2", tool=None)])
    assert len(hypotheses) == 2
    for payload in hypotheses:
        assert payload["origin"] == "asm"
        assert payload["evidence_level_cap"] == "l4_hypothesis"
        assert payload["evidence_criteria"], "a hypothesis without evidence criteria is not a work order"
        Hypothesis.model_validate({k: v for k, v in payload.items() if k != "provenance"})

    first = hypotheses[0]
    assert first["suggested_probes"] == ["curl_http_probe"]
    assert first["target_binding"] == "https://example.test/admin"


def test_hypothesis_derivation_is_empty_for_no_findings() -> None:
    assert hypotheses_from_findings([]) == []


def test_hypothesis_binding_prefers_a_real_target_over_the_finding_id() -> None:
    """A finding without its own URL must bind to the observed site, not an id."""

    from netsec_control_plane.asm_depth import hypotheses_from_findings as derive

    finding = _Finding(finding_id="asm-technology-abc123", url="", param="")
    derived = derive([finding], fallback_binding="http://192.168.78.1:9100/")
    assert derived[0]["target_binding"] == "http://192.168.78.1:9100/"
    # Without any observed target we keep the id, and the UI masks it.
    assert derive([finding])[0]["target_binding"] == "asm-technology-abc123"


def test_stored_hypothesis_bindings_are_repaired_for_display() -> None:
    """An older run's stored hypotheses must not print an internal id."""

    from netsec_control_plane.asm_depth import _presentable_binding

    assert _presentable_binding("finding_httpx_technology-disclosure_15b2", "http://site/") == "http://site/"
    assert _presentable_binding("candidate:asm-technology-7fb3", "http://site/") == "http://site/"
    assert _presentable_binding("redirect:cross_domain:http://login.php", "http://site/") == "http://site/"
    assert _presentable_binding("http://192.168.78.1:9100/login", "http://site/") == "http://192.168.78.1:9100/login"
    assert _presentable_binding("", "http://site/") == "http://site/"


class _Asset:
    def __init__(self, asset_id: str, value: str, asset_type: str, status: str = "approved"):
        self.asset_id = asset_id
        self.value = value
        self.asset_type = asset_type
        self.status = status


class _Engagement:
    def __init__(self, roots):
        self.scope_snapshot = type("_Scope", (), {"allowed_roots": tuple(roots)})()


def test_scope_shape_classifies_a_single_url_ip_target_as_direct() -> None:
    """A bare-IP URL must not inherit the domain lane from an asset_type label."""

    from netsec_control_plane.app import _asm_scope_shape

    engagement = _Engagement(["192.168.78.1/32", "http://192.168.78.1:9100/"])
    # The discovery layer routinely labels the URL's host a "subdomain".
    assets = [
        _Asset("a-sub", "192.168.78.1:9100", "subdomain"),
        _Asset("a-url", "http://192.168.78.1:9100/", "url"),
    ]
    shape = _asm_scope_shape(engagement, assets)
    assert shape.has_url is True
    assert shape.has_domain is False, "an IP host must not be classified as a domain"
    assert shape.has_ip is True
    assert shape.has_cidr is False, "/32 is a single host, not a range"
    plan = build_recon_plan(shape)
    assert plan.intensity == "direct"
    assert "web" in plan.lanes_required
    # A URL whose host is an IP:port also gets the bounded liveness/top-ports
    # lane (that is what makes IP scopes produce assets at all), but never the
    # domain or organisation lanes.
    assert plan.lanes_required == ("web", "service_port")
    assert "domain" not in plan.lanes_required
    assert "org_asn" not in plan.lanes_required
    assert "active_subdomain_bruteforce" not in plan.channels_required


def test_pure_url_scope_stays_in_the_web_lane_only() -> None:
    # A hostname URL carries a domain (so it gets the domain lane); a scope with
    # nothing but a Web target and no IP/domain stays Web-only.
    shape = ScopeShape(has_url=True, has_domain=False, has_ip=False, amount=1)
    plan = build_recon_plan(shape)
    assert plan.lanes_required == ("web",)
    assert plan.intensity == "direct"


def test_scope_shape_recognises_a_real_domain_scope() -> None:
    from netsec_control_plane.app import _asm_scope_shape

    engagement = _Engagement(["example.test"])
    shape = _asm_scope_shape(engagement, [_Asset("a-1", "www.example.test", "subdomain")])
    assert shape.has_domain is True
    assert shape.has_ip is False
    plan = build_recon_plan(shape)
    assert plan.intensity == "standard"
    assert "domain" in plan.lanes_required
