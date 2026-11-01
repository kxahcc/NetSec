from netsec_control_plane.workspace_state import CANDIDATE, CONFIRMED, Channel, WorkspaceState
from netsec_control_plane.subagent_parallel import (
    SubagentFanoutPolicy,
    build_subagent_fanout_requests,
    build_subagent_fanout_requests_from_channels,
    build_subagent_spawn_plan,
    dispatched_fanout_categories,
    is_fanout_worthy_category,
    merge_subagent_results,
    partition_channel_dicts,
    partition_channels,
    should_fan_out,
)


def _state():
    return WorkspaceState(engagement_id="eng_1", channels={
        "sqli": Channel(channel_id="sqli", category="sqli", status=CANDIDATE),
        "xss": Channel(channel_id="xss", category="xss", status=CANDIDATE),
        "done": Channel(channel_id="done", category="sqli", status="confirmed"),
    })


def test_partition_channels_excludes_terminal():
    groups = partition_channels(_state())
    assert dict(groups) == {"sqli": ("sqli",), "xss": ("xss",)}


def test_build_subagent_spawn_plan_is_deterministic_and_execution_free():
    groups = (("sqli", ("sqli",)), ("xss", ("xss",)))
    plan = build_subagent_spawn_plan(groups, profile_resolver=lambda category: f"{category}_validator")
    assert [spec.category for spec in plan] == ["sqli", "xss"]
    assert plan[0].profile == "sqli_validator"
    assert plan[0].channel_ids == ("sqli",)
    assert "sqli" in plan[0].task


def test_merge_subagent_results_applies_channel_through_event_path():
    state = _state()
    state = merge_subagent_results(state, [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "sqli", "status": "confirmed", "evidence_refs": ["ev_1"]}},
    ])
    assert state.channels["sqli"].status == CONFIRMED
    assert state.journal[-1]["event_type"] == "workspace.channel_updated"


def test_merge_subagent_results_rejects_illegal_transition():
    state = _state()
    state = merge_subagent_results(state, [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "sqli", "status": "bogus"}},
    ])
    assert state.channels["sqli"].status == CANDIDATE


def test_should_fan_out_gates_on_channel_count():
    state = _state()
    assert should_fan_out(state, policy=SubagentFanoutPolicy(min_channels=3)) is False
    assert should_fan_out(state, policy=SubagentFanoutPolicy(min_channels=2)) is True


def test_subagent_fanout_policy_from_mapping():
    policy = SubagentFanoutPolicy.from_mapping({})
    assert policy.min_channels == 2
    assert policy.max_groups == 4

    policy = SubagentFanoutPolicy.from_mapping({"min_channels": 3, "max_groups": 5})
    assert policy.min_channels == 3
    assert policy.max_groups == 5


def test_spawn_spec_to_spawn_request_matches_agent_spawn_shape():
    spec = build_subagent_spawn_plan(
        (("sqli", ("candidate:sqli",)),),
        profile_resolver=lambda _: "sql_injection_validator",
    )[0]
    request = spec.to_spawn_request(
        parent_agent_id="parent-1",
        scope_snapshot_id="scope-1",
        risk_mode="manual_review",
        actor_id="operator",
        spawn_reason="coverage_fanout",
    )
    assert request["name"] == "sqli-validator"
    assert request["profile"] == "sql_injection_validator"
    assert request["worker_kind"] == "subagent"
    assert request["scope_snapshot_id"] == "scope-1"
    assert request["risk_mode"] == "manual_review"
    assert request["metadata"]["spawned_by"] == "parent-1"
    assert request["metadata"]["subagent_parallel_group"] == "sqli:candidate:sqli"


def test_build_subagent_fanout_requests_from_events():
    events = [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "candidate", "category": "sqli"}},
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:xss", "status": "candidate", "category": "xss"}},
    ]
    requests = build_subagent_fanout_requests(
        "eng_1",
        events,
        policy=SubagentFanoutPolicy(min_channels=2),
        profile_resolver=lambda category: f"{category}_validator",
        parent_agent_id="parent-1",
        scope_snapshot_id="scope-1",
        risk_mode="manual_review",
        actor_id="operator",
    )
    assert len(requests) == 2
    assert {request["metadata"]["subagent_parallel_group"] for request in requests} == {"sqli:candidate:sqli", "xss:candidate:xss"}


def test_build_subagent_fanout_requests_respects_min_channels():
    events = [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "candidate", "category": "sqli"}},
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:xss", "status": "candidate", "category": "xss"}},
    ]
    requests = build_subagent_fanout_requests(
        "eng_1",
        events,
        policy=SubagentFanoutPolicy(min_channels=3),
    )
    assert requests == ()


def test_partition_channels_includes_every_declared_class():
    state = WorkspaceState(engagement_id="eng_1", channels={
        "sqli": Channel(channel_id="sqli", category="sqli", status=CANDIDATE),
        "info": Channel(channel_id="info", category="info_disclosure", status=CANDIDATE),
        "autoindex": Channel(channel_id="autoindex", category="autoindex", status=CANDIDATE),
    })
    groups = partition_channels(state, max_groups=4)
    assert dict(groups) == {
        "sqli": ("sqli",),
        "info_disclosure": ("info",),
        "autoindex": ("autoindex",),
    }


def test_partition_channels_dedupes_dispatched_channels_not_whole_categories():
    state = WorkspaceState(engagement_id="eng_1", channels={
        "sqli": Channel(channel_id="sqli", category="sqli", status=CANDIDATE),
        "xss": Channel(channel_id="xss", category="xss", status=CANDIDATE),
    })
    groups = partition_channels(
        state,
        max_groups=4,
        dispatched_categories=frozenset({"sqli:sqli"}),
    )
    assert dict(groups) == {"xss": ("xss",)}


def test_dispatched_fanout_categories_from_events():
    events = [
        {"event_type": "agent_graph.registered", "payload": {"metadata": {"spawn_reason": "coverage_fanout", "subagent_parallel_group": "sqli"}}},
        {"event_type": "agent_graph.registered", "payload": {"metadata": {"spawn_reason": "model_spawn"}}},
    ]
    assert dispatched_fanout_categories(events) == frozenset({"sqli"})


def test_is_fanout_worthy_category():
    assert is_fanout_worthy_category("sqli") is True
    assert is_fanout_worthy_category("command_injection") is True
    assert is_fanout_worthy_category("info_disclosure") is True
    assert is_fanout_worthy_category("target_specific_abuse") is True
    assert is_fanout_worthy_category("") is False


def test_partition_channel_dicts_allows_unknown_and_same_category_channels():
    groups = partition_channel_dicts(
        (
            {"channel_id": "sqli-1", "category": "sqli"},
            {"channel_id": "sqli-2", "category": "sqli"},
            {"channel_id": "custom-1", "category": "target_specific_abuse"},
        ),
        max_groups=8,
    )

    assert groups == (
        ("target_specific_abuse", ("custom-1",)),
        ("sqli", ("sqli-1",)),
        ("sqli", ("sqli-2",)),
    )


def test_spawn_subagent_fanout_merges_profile_and_fanout_metadata(tmp_path):
    import types

    from netsec_control_plane.sql_store import SqlControlPlaneStore
    from netsec_control_plane.app_helpers import spawn_subagent_fanout
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = SqlControlPlaneStore(f"sqlite:///{tmp_path / 'fanout.db'}")
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng_fanout", root_urls=["http://x/"], risk_mode="open_mode")
    )

    class _HostRun:
        pass

    host_run = _HostRun()
    host_run.handoff = types.SimpleNamespace(scope_snapshot=types.SimpleNamespace(snapshot_id="scope1"))
    store.get_host_run = lambda engagement_id, run_id: host_run
    store.list_host_runs = lambda engagement_id: [types.SimpleNamespace(status="running")]

    stage_state = types.SimpleNamespace(
        engagement_id="eng_fanout",
        host_run_id="run1",
        mission_id="m1",
        conversation_id="c1",
        graph_run_id="g1",
        risk_mode="open_mode",
        attack_channels=(
            {
                "finding_id": "candidate:sqli",
                "category": "sqli",
                "url": "http://x/vulnerabilities/sqli/",
                "method": "GET",
                "param": "id",
            },
            {"finding_id": "candidate:xss", "category": "xss"},
        ),
    )
    def profile_resolver(category: str) -> str:
        return "sql_injection_validator" if category == "sqli" else "xss_validator"

    first = spawn_subagent_fanout(
        engagement_id="eng_fanout",
        run_id="run1",
        actor_id="op",
        stage_state=stage_state,
        policy=SubagentFanoutPolicy(),
        store=store,
        profile_resolver=profile_resolver,
    )
    second = spawn_subagent_fanout(
        engagement_id="eng_fanout",
        run_id="run1",
        actor_id="op",
        stage_state=stage_state,
        policy=SubagentFanoutPolicy(),
        store=store,
        profile_resolver=profile_resolver,
    )
    assert first == 2
    assert second == 0

    registered = [e for e in store.list_events("eng_fanout") if e.event_type == "agent_graph.registered"]
    assert len(registered) == 2
    for event in registered:
        metadata = event.payload.get("metadata") or {}
        assert metadata.get("spawn_reason") == "coverage_fanout"
        assert metadata.get("subagent_parallel_group") in {"sqli:candidate:sqli", "xss:candidate:xss"}
        assert metadata.get("subagent_profile")
    created_tasks = [e for e in store.list_events("eng_fanout") if e.event_type == "agent_runtime.task_created"]
    assert len(created_tasks) == 2
    for event in created_tasks:
        task_metadata = event.payload.get("task", {}).get("metadata") or {}
        budget = task_metadata.get("subagent_budget") or {}
        assert budget.get("max_tokens") == 250_000
        assert budget.get("ttl_seconds") == 300
    sqli_task = next(
        event.payload.get("task", {})
        for event in created_tasks
        if (event.payload.get("task", {}).get("metadata") or {}).get("subagent_parallel_channel_id")
        == "candidate:sqli"
    )
    assigned = (sqli_task.get("metadata") or {}).get("parent_context", {}).get("assigned_channel") or {}
    assert assigned.get("url") == "http://x/vulnerabilities/sqli/"
    assert assigned.get("method") == "GET"
    assert assigned.get("param") == "id"


def test_spawn_subagent_fanout_binds_from_assigned_channel_not_channel_id(tmp_path, monkeypatch):
    import types

    from netsec_control_plane import subagent_parallel
    from netsec_control_plane.sql_store import SqlControlPlaneStore
    from netsec_control_plane.app_helpers import spawn_subagent_fanout
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = SqlControlPlaneStore(f"sqlite:///{tmp_path / 'fanout-binding.db'}")
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng_fanout_binding", root_urls=["http://x/"], risk_mode="open_mode")
    )
    host_run = types.SimpleNamespace(
        handoff=types.SimpleNamespace(scope_snapshot=types.SimpleNamespace(snapshot_id="scope1"))
    )
    store.get_host_run = lambda engagement_id, run_id: host_run

    stage_state = types.SimpleNamespace(
        engagement_id="eng_fanout_binding",
        host_run_id="run1",
        mission_id="m1",
        conversation_id="c1",
        graph_run_id="g1",
        risk_mode="open_mode",
        attack_channels=(),
    )
    request = {
        "name": "path_traversal-validator",
        "task": "Validate the assigned path traversal channel.",
        "profile": "path_traversal_validator",
        "skills": [],
        "agent_role": "web_asset_intelligence",
        "worker_kind": "safe_validation",
        "priority": 55,
        "metadata": {
            "spawned_by": "run1",
            "spawn_reason": "coverage_fanout",
            "parent_context": {
                "assigned_channel": {
                    "url": "http://x/vulnerabilities/fi/?page=/etc/hostname",
                    "category": "path_traversal",
                }
            },
            "subagent_parallel_group": "path_traversal:obligation:does-not-match-board-id",
            "subagent_parallel_category": "path_traversal",
            "subagent_parallel_channel_id": "obligation:does-not-match-board-id",
        },
    }
    monkeypatch.setattr(
        subagent_parallel,
        "build_subagent_fanout_requests_from_channels",
        lambda *args, **kwargs: (request,),
    )

    spawned = spawn_subagent_fanout(
        engagement_id="eng_fanout_binding",
        run_id="run1",
        actor_id="op",
        stage_state=stage_state,
        policy=SubagentFanoutPolicy(min_channels=1),
        store=store,
        profile_resolver=lambda category: "path_traversal_validator",
    )

    assert spawned == 1
    created = next(
        event.payload["task"]
        for event in store.list_events("eng_fanout_binding")
        if event.event_type == "agent_runtime.task_created"
    )
    metadata = created["metadata"]
    assert metadata["obligation_binding"] == "not_in_ledger"
    assert "path_traversal" in metadata["obligation_id_candidate"]


def test_partition_channel_dicts_and_build_requests_from_channels():
    channels = [
        {
            "finding_id": "candidate:sqli",
            "category": "sqli",
            "url": "http://x/sqli",
            "method": "GET",
            "param": "id",
        },
        {"finding_id": "candidate:sqli_blind", "category": "sqli"},
        {"finding_id": "candidate:xss_r", "category": "xss"},
        {"finding_id": "candidate:info", "category": "info_disclosure"},
    ]
    groups = partition_channel_dicts(channels, max_groups=4)
    assert [category for category, _ in groups] == [
        "info_disclosure",
        "sqli",
        "sqli",
        "xss",
    ]
    assert {channel_id for _, ids in groups for channel_id in ids} == {
        "candidate:sqli",
        "candidate:sqli_blind",
        "candidate:xss_r",
        "candidate:info",
    }

    requests = build_subagent_fanout_requests_from_channels(
        channels,
        policy=SubagentFanoutPolicy(min_channels=2),
        profile_resolver=lambda c: f"{c}_profile",
        parent_agent_id="p",
        scope_snapshot_id="s",
        risk_mode="open_mode",
        actor_id="o",
    )
    assert len(requests) == 4
    assert {r["name"] for r in requests} == {
        "sqli-validator",
        "xss-validator",
        "info_disclosure-validator",
    }
    sqli_request = next(
        request for request in requests if request["metadata"]["subagent_parallel_channel_id"] == "candidate:sqli"
    )
    assigned = (sqli_request.get("metadata") or {}).get("parent_context", {}).get("assigned_channel") or {}
    assert assigned.get("url") == "http://x/sqli"
    assert assigned.get("method") == "GET"
    assert assigned.get("param") == "id"


def test_partition_channel_dicts_respects_objective_categories():
    channels = [
        {"finding_id": "candidate:sqli", "category": "sqli"},
        {"finding_id": "candidate:xss", "category": "xss"},
        {"finding_id": "candidate:csrf", "category": "csrf"},
    ]

    groups = partition_channel_dicts(
        channels,
        max_groups=4,
        allowed_categories=frozenset({"sqli"}),
    )

    assert dict(groups) == {"sqli": ("candidate:sqli",)}


def test_spawn_subagent_fanout_passes_objective_categories(monkeypatch):
    import types

    from netsec_control_plane import subagent_parallel
    from netsec_control_plane.app_helpers import spawn_subagent_fanout

    captured = {}

    def fake_build(*args, **kwargs):
        captured.update(kwargs)
        return ()

    monkeypatch.setattr(
        subagent_parallel,
        "build_subagent_fanout_requests_from_channels",
        fake_build,
    )
    store = types.SimpleNamespace(
        list_events=lambda engagement_id: (),
        get_host_run=lambda engagement_id, run_id: types.SimpleNamespace(
            handoff=types.SimpleNamespace(
                scope_snapshot=types.SimpleNamespace(
                    snapshot_id="scope-1",
                    objectives="Only validate SQL injection. Do not test other classes.",
                )
            )
        ),
    )
    stage_state = types.SimpleNamespace(
        risk_mode="open_mode",
        attack_channels=(),
    )

    spawned = spawn_subagent_fanout(
        engagement_id="eng-objective-fanout",
        run_id="run-objective-fanout",
        actor_id="operator",
        stage_state=stage_state,
        policy=SubagentFanoutPolicy(min_channels=1),
        store=store,
        profile_resolver=lambda category: f"{category}_validator",
    )

    assert spawned == 0
    assert captured["allowed_categories"] == frozenset({"sqli"})


def test_fanout_task_template_forces_batched_probe_and_verdict():
    plan = build_subagent_spawn_plan((("sqli", ("sqli",)),))
    task = plan[0].task
    assert "parallel batch" in task
    assert "confirmed / refuted / unresolved" in task
    # A subagent may not be told to refute an unresolved channel: the previous
    # template capped the run at three model turns and instructed "if a probe is
    # inconclusive, refute the channel", which converts a budget limit into a
    # false negative. The budget itself is enforced by the runtime
    # (subagent_budget: max_tokens/ttl_seconds), so the prompt only states the
    # honesty rule and the batching rule.
    assert "unresolved" in task
    assert "record the alternatives you attempted" in task
    assert "refute the channel with the evidence already collected" not in task
    assert "Total model turns must not exceed" not in task
