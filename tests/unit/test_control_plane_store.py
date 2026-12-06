from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.app_helpers import _sync_host_runs_with_pool_state  # noqa: E402
from netsec_control_plane.agent_runtime import _engagement_worker_pool_paused  # noqa: E402
from netsec_control_plane.host_target_state_contract import (  # noqa: E402
    validate_host_target_state_transition,
)
from netsec_control_plane.store import (  # noqa: E402
    _normalize_event_created_at,
    _normalize_event_sequence_clocks,
)
from netsec_v2_contracts import (  # noqa: E402
    AgentEvent,
    AssetStatus,
    AssetType,
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    LayeredQuotas,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def populated_store() -> tuple[InMemoryControlPlaneStore, str, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-1", root_domains=("example.test",))
    )
    result = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(asset_type=AssetType.SUBDOMAIN, value="WWW.Example.Test", source_id="ct-1", source_type="ct"),
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="dns-1",
                source_type="dns",
                risk_flags=("cdn",),
            ),
        ),
    )
    return store, engagement.engagement_id, result.assets[0].asset_id


def test_store_creates_engagement_and_append_only_event() -> None:
    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-1", root_domains=("Example.Test.",), cidrs=("192.0.2.0/24",))
    )

    assert record.scope_snapshot.allowed_roots == ("192.0.2.0/24", "example.test")
    events = store.list_events("eng-1")
    assert len(events) == 1
    assert events[0].event_type == "engagement.created"


def test_far_off_event_clocks_are_normalized_to_control_plane_utc() -> None:
    now = datetime.now(timezone.utc)
    normal = AgentEvent(
        event_id="evt-normal",
        engagement_id="eng-1",
        event_type="test.event",
        actor="tester",
        created_at=now,
    )
    future = normal.model_copy(
        update={"event_id": "evt-future", "created_at": now + timedelta(hours=6)}
    )
    past = normal.model_copy(
        update={"event_id": "evt-past", "created_at": now - timedelta(hours=6)}
    )

    assert _normalize_event_created_at(normal) is normal
    for event in (future, past):
        normalized = _normalize_event_created_at(event)
        assert normalized.created_at != event.created_at
        assert abs((normalized.created_at - datetime.now(timezone.utc)).total_seconds()) < 5


def test_read_side_removes_historical_future_timestamp_outliers() -> None:
    base = datetime(2026, 10, 26, 18, 25, 21, tzinfo=timezone.utc)
    template = AgentEvent(
        event_id="evt-base",
        engagement_id="eng-1",
        event_type="test.event",
        actor="tester",
        created_at=base,
    )
    events = (
        template,
        template.model_copy(
            update={"event_id": "evt-future", "created_at": base + timedelta(hours=6)}
        ),
        template.model_copy(
            update={
                "event_id": "evt-future-2",
                "created_at": base + timedelta(hours=6, minutes=1),
            }
        ),
        template.model_copy(
            update={"event_id": "evt-next", "created_at": base + timedelta(seconds=10)}
        ),
    )

    normalized = _normalize_event_sequence_clocks(events)

    assert normalized[1].created_at == normalized[3].created_at
    assert normalized[2].created_at == normalized[3].created_at
    assert all(left.created_at <= right.created_at for left, right in zip(normalized, normalized[1:]))


def test_store_ingests_and_deduplicates_candidate_assets() -> None:
    store, engagement_id, asset_id = populated_store()

    assets = store.list_assets(engagement_id)

    assert len(assets) == 1
    assert assets[0].asset_id == asset_id
    assert assets[0].status is AssetStatus.CANDIDATE
    assert {source.source_id for source in assets[0].sources} == {"ct-1", "dns-1"}
    assert store.list_events(engagement_id)[-1].event_type == "assets.ingested"


def test_asset_approval_records_decision_and_allows_target_selection() -> None:
    store, engagement_id, asset_id = populated_store()

    approval = store.approve_assets(engagement_id, (asset_id,), actor_id="operator", reason="owned lab domain")
    selection = store.select_targets(engagement_id, (asset_id,), actor_id="operator")

    assert approval.assets[0].status is AssetStatus.APPROVED
    assert approval.assets[0].scope_snapshot_id == "scope_1" or approval.assets[0].scope_snapshot_id.startswith("scope_")
    assert selection.selected_assets[0].asset_id == asset_id
    assert [event.event_type for event in store.list_events(engagement_id)] == [
        "engagement.created",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
    ]


def test_target_selection_blocks_candidates_and_over_quota() -> None:
    store, engagement_id, asset_id = populated_store()

    with pytest.raises(ContractViolation):
        store.select_targets(engagement_id, (asset_id,), actor_id="operator")

    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")

    with pytest.raises(ContractViolation):
        store.select_targets(
            engagement_id,
            (asset_id,),
            actor_id="operator",
            quotas=LayeredQuotas(deep_test_targets=0),
        )


def test_store_records_host_runs_and_append_only_events() -> None:
    store, engagement_id, asset_id = populated_store()
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-store-1",
        source_package_id="pkg-store-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-store-1",
            evidence_namespace="evidence-store-1",
            approval_queue_id="approval-store-1",
        ),
    )
    host_run = HostRunRecord(
        run_id="host-store-1",
        engagement_id=engagement_id,
        handoff=handoff,
    )

    created = store.create_host_run(host_run, actor="operator")

    assert created.run_id == "host-store-1"
    assert created.execution_backend == "langgraph_agent_worker"
    assert created.graph_entrypoint == "host_context_bootstrap"
    assert store.get_host_run(engagement_id, "host-store-1").handoff.handoff_id == "handoff-store-1"
    assert [run.run_id for run in store.list_host_runs(engagement_id)] == ["host-store-1"]
    assert store.list_events(engagement_id)[-1].event_type == "host_run.prepared"


def test_store_persists_one_host_target_state_outside_the_event_payload() -> None:
    store, engagement_id, asset_id = populated_store()
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-state-1",
        source_package_id="pkg-state-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-state-1",
            evidence_namespace="evidence-state-1",
            approval_queue_id="approval-state-1",
        ),
    )
    host_run = HostRunRecord(
        run_id="host-state-1",
        engagement_id=engagement_id,
        handoff=handoff,
    )
    store.create_host_run(host_run, actor="operator")
    state = {
        "engagement_id": engagement_id,
        "host_run_id": host_run.run_id,
        "target": "http://www.example.test/",
        "obligations": {"obligation:one": {"status": "pending"}},
    }

    store.save_host_target_state(engagement_id, host_run.run_id, state)

    assert store.get_host_target_state(engagement_id, host_run.run_id) == state
    state["obligations"]["obligation:one"]["status"] = "mutated-outside-store"
    stored = store.get_host_target_state(engagement_id, host_run.run_id)
    assert stored["obligations"]["obligation:one"]["status"] == "pending"
    stored["obligations"]["obligation:one"]["status"] = "mutated-read-copy"
    assert (
        store.get_host_target_state(engagement_id, host_run.run_id)["obligations"][
            "obligation:one"
        ]["status"]
        == "pending"
    )
    assert all(
        "state" not in event.payload
        for event in store.list_events(engagement_id)
        if event.event_type.startswith("host.")
    )


def test_store_rejects_stale_terminal_and_identity_corrupting_state_writes() -> None:
    store, engagement_id, asset_id = populated_store()
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-state-guard",
        source_package_id="pkg-state-guard",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-state-guard",
            evidence_namespace="evidence-state-guard",
            approval_queue_id="approval-state-guard",
        ),
    )
    host_run = HostRunRecord(
        run_id="host-state-guard",
        engagement_id=engagement_id,
        handoff=handoff,
    )
    store.create_host_run(host_run, actor="operator")
    base = {
        "engagement_id": engagement_id,
        "host_run_id": host_run.run_id,
        "target": "http://www.example.test/",
        "turn_index": 3,
        "terminal_status": "",
        "evidence_refs": ["ev-1"],
        "obligations": {"obligation:one": {"status": "accepted"}},
    }
    store.save_host_target_state(engagement_id, host_run.run_id, base)

    with pytest.raises(ContractViolation, match="revision regressed"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**base, "turn_index": 2},
        )
    with pytest.raises(ContractViolation, match="identity changed"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**base, "target": "http://other.example.test/", "turn_index": 4},
        )
    with pytest.raises(ContractViolation, match="dropped evidence"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**base, "turn_index": 4, "evidence_refs": []},
        )
    with pytest.raises(ContractViolation, match="terminal obligation state changed"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {
                **base,
                "turn_index": 4,
                "obligations": {"obligation:one": {"status": "testing"}},
            },
        )

    terminal = {**base, "turn_index": 4, "terminal_status": "finished"}
    store.save_host_target_state(engagement_id, host_run.run_id, terminal)
    with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**terminal, "turn_index": 5},
        )
    with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**terminal, "terminal_status": "budget_exhausted"},
        )

    reconciled = {
        **terminal,
        "terminal_status": "budget_exhausted",
        "budget": {
            "completion_state_reconciled_from": "finished",
            "completion_state_reconciliation": (
                "worker_terminal_outcome_overrides_host_state"
            ),
        },
    }
    store.save_host_target_state(engagement_id, host_run.run_id, reconciled)
    with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
        store.save_host_target_state(
            engagement_id,
            host_run.run_id,
            {**reconciled, "terminal_status": "finished"},
        )

    recovered = {
        **reconciled,
        "terminal_status": "",
        "budget": {
            **reconciled["budget"],
            "terminal_recovery": {
                "authority": "operator_checkpoint_resume",
                "from_terminal_status": "budget_exhausted",
                "from_revision": 4,
                "checkpoint_id": "checkpoint-r188",
            },
        },
    }
    store.save_host_target_state(engagement_id, host_run.run_id, recovered)


def test_only_explicit_partial_finished_recovery_can_reopen_finished_state() -> None:
    old = {
        "engagement_id": "eng-partial",
        "host_run_id": "run-partial",
        "mission_id": "mission-partial",
        "target": "http://target.test/",
        "scope_snapshot_id": "scope-partial",
        "turn_index": 115,
        "terminal_status": "finished",
        "budget": {
            "completion_mode": "truthful_partial_finish",
            "completion_blocking_debt_count": 20,
        },
    }
    recovered = {
        **old,
        "terminal_status": "",
        "budget": {
            "terminal_recovery": {
                "authority": "operator_checkpoint_resume",
                "from_terminal_status": "finished",
                "from_revision": 115,
                "checkpoint_id": "checkpoint-r193",
                "finished_partial": True,
            }
        },
    }

    validate_host_target_state_transition(old, recovered)

    with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
        validate_host_target_state_transition(
            {**old, "budget": {}},
            recovered,
        )


def test_store_model_usage_ledger_records_and_survives_delete() -> None:
    store, engagement_id, _asset_id = populated_store()
    store.append_event(
        engagement_id,
        event_type="agent_runtime.model_call_completed",
        actor="worker",
        payload={
            "task_id": "t1",
            "provider": "deepseek_official",
            "model": "deepseek-v4-flash",
            "worker_kind": "web_surface",
            "duration_ms": 900,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "cached_prompt_tokens": 80,
                "uncached_prompt_tokens": 20,
            },
        },
    )
    assert len(store.list_model_usage(engagement_id)) == 1
    store.delete_engagement(engagement_id, actor_id="operator", reason="cleanup")
    assert len(store.list_model_usage(engagement_id)) == 1
    assert len(store.list_model_usage()) == 1


def test_deterministic_event_id_is_durable_and_conflicts_fail_closed() -> None:
    store, engagement_id, _asset_id = populated_store()
    request = {
        "event_id": "evt_deterministic_host_1",
        "event_type": "host.agent_turn.completed",
        "actor": "host_target_agent",
        "payload": {"turn_index": 7, "transition": "agent_turn"},
        "run_id": "host-run-1",
    }

    first = store.append_event(engagement_id, **request)
    before = store.count_events(engagement_id)
    mutation_version = store.mutation_version
    second = store.append_event(engagement_id, **request)

    assert second.event_id == first.event_id
    assert second.payload == first.payload
    assert store.count_events(engagement_id) == before
    assert store.mutation_version == mutation_version

    with pytest.raises(ContractViolation, match="already exists with different content"):
        store.append_event(
            engagement_id,
            **{**request, "payload": {"turn_index": 8}},
        )


def test_store_model_usage_derives_missing_uncached_prompt_tokens() -> None:
    store, engagement_id, _asset_id = populated_store()
    store.append_event(
        engagement_id,
        event_type="agent_runtime.model_call_completed",
        actor="worker",
        payload={
            "task_id": "t1",
            "provider": "zhipu",
            "model": "glm-5.3-flash",
            "worker_kind": "host_pentest",
            "duration_ms": 1200,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "cached_prompt_tokens": 60,
            },
        },
    )
    row = store.list_model_usage(engagement_id)[0]
    assert row.cached_prompt_tokens == 60
    assert row.uncached_prompt_tokens == 40


def test_sync_host_runs_with_pool_state_pauses_and_resumes_running_run() -> None:
    store, engagement_id, asset_id = populated_store()
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-pool-sync-1",
        source_package_id="pkg-pool-sync-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-pool-sync-1",
            evidence_namespace="evidence-pool-sync-1",
            approval_queue_id="approval-pool-sync-1",
        ),
    )
    host_run = store.create_host_run(
        HostRunRecord(run_id="host-pool-sync-1", engagement_id=engagement_id, handoff=handoff),
        actor="operator",
    )
    running = store.update_host_run(
        host_run.model_copy(update={"status": HostRunStatus.RUNNING, "execution_requested": True}),
        actor="operator",
    )
    assert running.status is HostRunStatus.RUNNING

    _sync_host_runs_with_pool_state(engagement_id, paused=True, actor_id="operator", active_store=store)
    assert store.get_host_run(engagement_id, "host-pool-sync-1").status is HostRunStatus.PAUSED

    _sync_host_runs_with_pool_state(engagement_id, paused=False, actor_id="operator", active_store=store)
    assert store.get_host_run(engagement_id, "host-pool-sync-1").status is HostRunStatus.RUNNING


def test_sync_host_runs_with_pool_state_preserves_prepared_run() -> None:
    """A prepared run has not requested execution; pool state must not fake one."""

    store, engagement_id, asset_id = populated_store()
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-pool-sync-prepared-1",
        source_package_id="pkg-pool-sync-prepared-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-pool-sync-prepared-1",
            evidence_namespace="evidence-pool-sync-prepared-1",
            approval_queue_id="approval-pool-sync-prepared-1",
        ),
    )
    store.create_host_run(
        HostRunRecord(run_id="host-pool-sync-prepared-1", engagement_id=engagement_id, handoff=handoff),
        actor="operator",
    )

    _sync_host_runs_with_pool_state(engagement_id, paused=True, actor_id="operator", active_store=store)
    prepared = store.get_host_run(engagement_id, "host-pool-sync-prepared-1")
    assert prepared.status is HostRunStatus.PREPARED
    assert prepared.execution_requested is False

    _sync_host_runs_with_pool_state(engagement_id, paused=False, actor_id="operator", active_store=store)
    resumed = store.get_host_run(engagement_id, "host-pool-sync-prepared-1")
    assert resumed.status is HostRunStatus.PREPARED
    assert resumed.execution_requested is False


def test_engagement_worker_pool_paused_projects_session_pause() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-pool-paused-1", root_domains=("example.test",))
    )
    engagement_id = engagement.engagement_id
    assert _engagement_worker_pool_paused(store.list_events(engagement_id)) is False

    store.append_event(
        engagement_id,
        event_type="agent_runtime.worker_pool_configured",
        actor="embedded_agent_worker",
        payload={"policy": {"enabled": True, "paused": True}, "reason": "budget"},
    )
    assert _engagement_worker_pool_paused(store.list_events(engagement_id)) is True


def test_count_events_filters_by_event_type() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-count-events-1", root_domains=("example.test",))
    )
    for _ in range(3):
        store.append_event(
            engagement.engagement_id,
            event_type="agent_runtime.tool_call_started",
            actor="worker",
            payload={},
        )
    store.append_event(
        engagement.engagement_id,
        event_type="agent_runtime.model_call_completed",
        actor="worker",
        payload={},
    )

    assert store.count_events(engagement.engagement_id) == 5
    assert store.count_events(engagement.engagement_id, "agent_runtime.tool_call_started") == 3


def test_worker_pool_pause_uses_ledger_order_not_mixed_timestamps() -> None:
    stale_pause = SimpleNamespace(
        event_type="agent_runtime.worker_pool_configured",
        payload={"policy": {"paused": True}},
        created_at=datetime(2026, 10, 26, 17, 31, tzinfo=timezone.utc),
        event_id="stale-pause",
    )
    newer_resume = SimpleNamespace(
        event_type="agent_runtime.worker_pool_configured",
        payload={"policy": {"paused": False}},
        created_at=datetime(2026, 10, 26, 11, 29, tzinfo=timezone.utc),
        event_id="newer-resume",
    )

    assert _engagement_worker_pool_paused((stale_pause, newer_resume)) is False
    assert _engagement_worker_pool_paused((newer_resume, stale_pause)) is True
