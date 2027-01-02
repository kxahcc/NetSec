from __future__ import annotations

import sys
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    CheckpointConflict,
    IdempotencyConflict,
    LeaseConflict,
    RunIdentityConflict,
    RuntimeV3SQLiteStore,
)
from agent.runtime.event_store import EventStoreError  # noqa: E402
from agent.runtime.event_store import TerminalStateConflict  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunCheckpoint,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
)


def _store(tmp_path: Path) -> RuntimeV3SQLiteStore:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(
            task_id="task-1",
            objective="Recover the flag.",
            task_type="ctf",
        ),
    )
    return store


def test_events_are_ordered_hashed_and_idempotent(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"target": "http://target.test"},
        idempotency_key="start",
    )
    duplicate = store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"target": "http://target.test"},
        idempotency_key="start",
    )
    second = store.append_event(
        "run-1",
        RunEventType.MODEL_DECISION,
        {"kind": "tool"},
        idempotency_key="model-1",
    )

    assert first == duplicate
    assert first.sequence == 2
    assert second.sequence == 3
    assert second.prev_event_sha256
    assert len(second.payload_sha256) == 64
    assert [row.sequence for row in store.events("run-1")] == [1, 2, 3]
    assert [row.sequence for row in store.events("run-1", after=2)] == [3]


def test_read_only_store_verifies_events_without_mutating_or_initializing(
    tmp_path: Path,
) -> None:
    path = tmp_path / "runtime-v3.sqlite3"
    writer = _store(tmp_path)
    writer.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="read-only-seed",
    )
    writer.close()

    reader = RuntimeV3SQLiteStore(path, read_only=True)
    try:
        runs = reader.list_runs()
        events = reader.events("run-1")
        assert runs[0]["run_id"] == "run-1"
        assert [event.sequence for event in events] == [1, 2]
        with pytest.raises(sqlite3.OperationalError):
            reader.append_event(
                "run-1",
                RunEventType.RUN_FINISHED,
                {"status": "succeeded"},
                idempotency_key="must-not-write",
            )
    finally:
        reader.close()

    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(FileNotFoundError):
        RuntimeV3SQLiteStore(missing, read_only=True)
    assert not missing.exists()


def test_idempotency_key_cannot_change_payload(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"value": 1},
        idempotency_key="same",
    )

    with pytest.raises(IdempotencyConflict):
        store.append_event(
            "run-1",
            RunEventType.RUN_STARTED,
            {"value": 2},
            idempotency_key="same",
        )


def test_event_schema_version_is_persisted_not_reapplied_as_a_default(
    tmp_path: Path,
) -> None:
    database = tmp_path / "schema-version.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    store.create_run(
        "run-schema",
        TaskSpec(task_id="task-schema", objective="Persist event schema."),
    )

    with sqlite3.connect(database) as connection:
        values = [
            row[0]
            for row in connection.execute(
                "SELECT schema_version FROM runtime_v3_events "
                "WHERE run_id = 'run-schema' ORDER BY sequence"
            ).fetchall()
        ]

    assert values
    assert set(values) == {"netsec.runtime_v3_event/1"}
    assert store.events("run-schema")[0].schema_version == values[0]
    store.close()


def test_checkpoint_is_written_with_event_transaction(tmp_path: Path) -> None:
    store = _store(tmp_path)
    checkpoint = RunCheckpoint(run_id="run-1", event_sequence=0, state={"step": 0})
    event = store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"ok": True},
        checkpoint=checkpoint,
        idempotency_key="start-with-checkpoint",
    )
    loaded = store.load_checkpoint("run-1")

    assert loaded is not None
    assert loaded.event_sequence == event.sequence


def test_checkpoint_cas_and_backwards_move_fail(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = store.append_event("run-1", RunEventType.RUN_STARTED, {})
    store.save_checkpoint(
        RunCheckpoint(run_id="run-1", event_sequence=first.sequence),
        expected_sequence=0,
    )
    with pytest.raises(CheckpointConflict):
        store.save_checkpoint(
            RunCheckpoint(run_id="run-1", event_sequence=first.sequence),
            expected_sequence=0,
        )

    second = store.append_event("run-1", RunEventType.MODEL_DECISION, {})
    store.save_checkpoint(
        RunCheckpoint(run_id="run-1", event_sequence=second.sequence),
        expected_sequence=first.sequence,
    )
    with pytest.raises(CheckpointConflict):
        store.save_checkpoint(
            RunCheckpoint(run_id="run-1", event_sequence=first.sequence)
        )


def test_store_persists_across_reopen_and_updates_status(tmp_path: Path) -> None:
    db = tmp_path / "runtime-v3.sqlite3"
    store = _store(tmp_path)
    store.append_event("run-1", RunEventType.RUN_STARTED, {})
    store.set_run_status(
        "run-1",
        RunStatus.PARTIAL,
        "budget_exhausted",
    )
    store.close()

    reopened = RuntimeV3SQLiteStore(db)
    row = reopened.run_row("run-1")
    assert row["status"] == "partial"
    assert row["terminal_reason"] == "budget_exhausted"
    assert len(reopened.events("run-1")) == 2


def test_concurrent_duplicate_append_creates_one_event(tmp_path: Path) -> None:
    store = _store(tmp_path)

    def append() -> str:
        return store.append_event(
            "run-1",
            RunEventType.RUN_STARTED,
            {"same": True},
            idempotency_key="parallel-start",
        ).event_id

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(lambda _index: append(), range(16)))

    assert len(set(ids)) == 1
    assert len(store.events("run-1")) == 2


def test_run_created_is_an_atomic_task_identity_event(tmp_path: Path) -> None:
    store = _store(tmp_path)
    event = store.events("run-1")[0]

    assert event.event_type == RunEventType.RUN_CREATED
    assert event.payload["task"]["task_id"] == "task-1"
    with pytest.raises(RunIdentityConflict):
        store.create_run(
            "run-1",
            TaskSpec(
                task_id="task-2",
                objective="A different task.",
                task_type="general",
            ),
        )


def test_event_chain_detects_payload_tampering(tmp_path: Path) -> None:
    db = tmp_path / "runtime-v3.sqlite3"
    store = _store(tmp_path)
    store.append_event("run-1", RunEventType.RUN_STARTED, {"ok": True})
    with sqlite3.connect(db) as connection:
        connection.execute(
            """
            UPDATE runtime_v3_events SET payload_json = ?
            WHERE run_id = 'run-1' AND sequence = 2
            """,
            ('{"ok":false}',),
        )

    with pytest.raises(EventStoreError, match="payload hash mismatch"):
        store.events("run-1")


def test_event_chain_rejects_deleted_prefix_and_missing_cursor(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"ok": True},
        idempotency_key="start",
    )
    db = tmp_path / "runtime-v3.sqlite3"
    connection = sqlite3.connect(db)
    connection.execute(
        "DELETE FROM runtime_v3_events WHERE run_id = 'run-1' AND sequence = 1"
    )
    connection.commit()
    connection.close()

    with pytest.raises(EventStoreError, match="sequence mismatch"):
        store.events("run-1")
    with pytest.raises(EventStoreError, match="not present"):
        store.events("run-1", after=1)
    with pytest.raises(EventStoreError, match="sequence mismatch"):
        store.events("run-1", after=2)
    with pytest.raises(EventStoreError, match="not contiguous"):
        store.append_event(
            "run-1",
            RunEventType.MODEL_DECISION,
            {"kind": "finish"},
            idempotency_key="after-corruption",
        )


def test_cursor_read_verifies_corruption_before_the_cursor(tmp_path: Path) -> None:
    db = tmp_path / "runtime-v3.sqlite3"
    store = _store(tmp_path)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"ok": True},
        idempotency_key="start",
    )
    store.append_event(
        "run-1",
        RunEventType.MODEL_DECISION,
        {"step": 1},
        idempotency_key="decision",
    )
    with sqlite3.connect(db) as connection:
        connection.execute(
            """
            UPDATE runtime_v3_events SET payload_json = ?
            WHERE run_id = 'run-1' AND sequence = 1
            """,
            ('{"ok":false}',),
        )

    with pytest.raises(EventStoreError, match="payload hash mismatch"):
        store.events("run-1", after=2)


def test_cancel_is_terminal_and_updates_run_status(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.append_event(
        "run-1",
        RunEventType.RUN_CANCELLED,
        {"summary": "operator cancelled"},
        idempotency_key="cancel",
    )

    row = store.run_row("run-1")
    assert row["status"] == RunStatus.CANCELLED


def test_recoverable_terminal_run_can_resume_from_the_same_event_history(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    store.append_event("run-1", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "model_protocol_failed"},
    )

    resumed = store.append_event(
        "run-1",
        RunEventType.RUN_RESUMED,
        {
            "event_cursor": 3,
            "previous_terminal_reason": "model_protocol_failed",
            "resume_reason": "parser repaired",
            "max_steps": 96,
        },
        actor="operator",
        idempotency_key="operator-resume:run-1:3",
    )
    continued = store.append_event(
        "run-1",
        RunEventType.MODEL_DECISION,
        {"kind": "finish"},
        idempotency_key="after-resume",
    )

    assert resumed.sequence == 4
    assert continued.sequence == 5
    row = store.run_row("run-1")
    assert row["status"] == RunStatus.RUNNING
    assert row["terminal_reason"] == ""


def test_budget_extension_revises_only_the_operator_selected_bound(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = TaskSpec(
        task_id="task-1",
        objective="Recover the flag.",
        task_type="general",
        metadata={"max_steps": 8, "stable": "value"},
    )
    store.create_run("run-1", task)
    store.append_event("run-1", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    with pytest.raises(TerminalStateConflict, match="budget extension"):
        store.append_event(
            "run-1",
            RunEventType.RUN_RESUMED,
            {
                "previous_terminal_reason": "budget_exhausted",
                "max_steps": 12,
                "revised_from_max_steps": 8,
            },
            actor="operator",
            idempotency_key="unapproved-budget-resume",
        )

    updated = store.extend_run_max_steps("run-1", 12)

    assert updated.metadata["max_steps"] == 12
    assert updated.metadata["max_steps_revised_from"] == 8
    assert updated.metadata["stable"] == "value"
    assert store.task("run-1").metadata["max_steps"] == 12


def test_budget_extension_validates_bounds_before_mutating_the_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = TaskSpec(
        task_id="task-budget-bounds",
        objective="Contain every invalid budget extension.",
        task_type="general",
        metadata={
            "max_steps": 8,
            "execution_budget": {
                "run_limits": {
                    "max_cost_usd": 0.2,
                    "max_uncached_tokens": 100_000,
                    "max_tool_calls": 50,
                },
                "root_role": "main_agent",
                "agent_limits_by_role": {
                    "main_agent": {
                        "max_cost_usd": 0.2,
                        "max_total_tokens": 1_000_000,
                        "max_tool_calls": 50,
                    }
                },
            },
        },
    )
    store.create_run("run-budget-bounds", task)
    store.append_event("run-budget-bounds", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-budget-bounds",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    invalid_calls = (
        ({"max_steps": 0}, "max_steps must be positive"),
        ({"max_steps": 8}, "max_steps must increase"),
        ({"max_cost_usd": float("nan")}, "positive finite"),
        ({"max_cost_usd": 0.2}, "max_cost_usd must increase"),
        ({"max_uncached_tokens": 100_000}, "max_uncached_tokens must increase"),
        ({"max_total_tokens": 1_000_000}, "max_total_tokens must increase"),
    )
    for arguments, message in invalid_calls:
        with pytest.raises(ValueError, match=message):
            store.extend_run_budget("run-budget-bounds", **arguments)

    unchanged = store.task("run-budget-bounds")
    assert unchanged.metadata["max_steps"] == 8
    assert "budget_extensions" not in unchanged.metadata


def test_budget_extension_uses_the_tightest_policy_ceiling(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = TaskSpec(
        task_id="task-policy-ceiling",
        objective="Raise from the effective policy ceiling, not only the manifest copy.",
        task_type="general",
        metadata={
            "execution_budget": {
                "run_limits": {"max_cost_usd": 0.2},
                "root_role": "main_agent",
                "agent_limits_by_role": {"main_agent": {"max_cost_usd": 0.2}},
            },
            "run_budget_policy": {"max_cost_usd": 0.1},
        },
    )
    store.create_run("run-policy-ceiling", task)
    store.append_event("run-policy-ceiling", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-policy-ceiling",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    updated = store.extend_run_budget("run-policy-ceiling", max_cost_usd=0.15)
    extension = updated.metadata["budget_extensions"][-1]

    assert extension["previous"]["max_cost_usd"] == 0.1
    assert extension["effective"]["max_cost_usd"] == 0.15
    assert updated.metadata["run_budget_policy"]["max_cost_usd"] == 0.15
    assert updated.metadata["execution_budget"]["run_limits"]["max_cost_usd"] == 0.15


def test_budget_extension_keeps_unchanged_effective_limits(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = TaskSpec(
        task_id="task-preserve-effective",
        objective="Preserve unchanged ceilings in the extension record.",
        task_type="general",
        metadata={
            "max_steps": 12,
            "execution_budget": {
                "run_limits": {
                    "max_cost_usd": 5.0,
                    "max_uncached_tokens": 2_500_000,
                    "max_total_tokens": 15_000_000,
                    "max_tool_calls": 4_000,
                },
                "root_role": "main_agent",
                "agent_limits_by_role": {},
            },
        },
    )
    store.create_run("run-preserve-effective", task)
    store.append_event(
        "run-preserve-effective",
        RunEventType.RUN_STARTED,
        {},
    )
    store.append_event(
        "run-preserve-effective",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    updated = store.extend_run_budget(
        "run-preserve-effective",
        max_total_tokens=1_000_000_000,
    )
    extension = updated.metadata["budget_extensions"][-1]

    assert extension["previous"] == {
        "max_steps": 12,
        "max_cost_usd": 5.0,
        "max_uncached_tokens": 2_500_000,
        "max_tool_calls": 4_000,
        "max_total_tokens": 15_000_000,
    }
    assert extension["effective"] == {
        **extension["previous"],
        "max_total_tokens": 1_000_000_000,
    }


def test_recoverable_resume_rejects_a_forged_budget_extension(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = TaskSpec(
        task_id="task-forged-extension",
        objective="Bind every operator extension into the resume event.",
        task_type="general",
        metadata={
            "max_steps": 8,
            "execution_budget": {
                "run_limits": {"max_cost_usd": 0.2},
                "root_role": "main_agent",
                "agent_limits_by_role": {
                    "main_agent": {"max_cost_usd": 0.2}
                },
            },
        },
    )
    store.create_run("run-forged-extension", task)
    store.append_event("run-forged-extension", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-forged-extension",
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "provider_failed"},
    )
    updated = store.extend_run_budget("run-forged-extension", max_cost_usd=0.4)
    stored_extension = updated.metadata["budget_extensions"][-1]
    forged_extension = {
        **stored_extension,
        "effective": {**stored_extension["effective"], "max_cost_usd": 0.8},
    }

    with pytest.raises(TerminalStateConflict, match="does not match"):
        store.append_event(
            "run-forged-extension",
            RunEventType.RUN_RESUMED,
            {
                "previous_terminal_reason": "provider_failed",
                "resume_reason": "operator retry",
                "max_steps": 8,
                "budget_extension": forged_extension,
            },
            actor="operator",
            idempotency_key="forged-extension",
        )

    resumed = store.append_event(
        "run-forged-extension",
        RunEventType.RUN_RESUMED,
        {
            "previous_terminal_reason": "provider_failed",
            "resume_reason": "operator retry",
            "max_steps": 8,
            "budget_extension": stored_extension,
        },
        actor="operator",
        idempotency_key="verified-extension",
    )
    assert resumed.payload["budget_extension"] == stored_extension
    assert store.run_row("run-forged-extension")["status"] == RunStatus.RUNNING


def test_ephemeral_target_rebind_changes_only_the_platform_target_generation(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    old_target = "http://172.30.0.5:8080"
    new_target = "http://172.30.0.9:8080"

    def handle(target: str, generation: int) -> dict[str, object]:
        return {
            "schema_version": "netsec.runtime_v3_target_handle/1",
            "lifecycle": "ephemeral",
            "owner": "platform",
            "engine": "docker",
            "runtime": "docker",
            "run_id": "run-target-rebind",
            "adapter_id": "fixture-ephemeral",
            "container_name": "netsec-v3-target-rebind",
            "container_id": f"container-{generation}",
            "network_name": "netsec-v3-net-rebind",
            "target": target,
            "container_port": 8080,
            "protocol": "http",
            "health_path": "/",
            "spec_sha256": "a" * 64,
            "generation": generation,
            "provisioned_at": "2026-12-28T00:00:00+00:00",
        }

    task = TaskSpec(
        task_id="task-target-rebind",
        objective="Continue after a disposable target was destroyed.",
        task_type="ctf",
        target=old_target,
        adapter_id="fixture-ephemeral",
        environment_id="runtime-v3-isolated-container",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        capability_packs=("ctf",),
        metadata={
            "scope_targets": [old_target],
            "target_lifecycle_handle": handle(old_target, 1),
        },
    )
    store.create_run("run-target-rebind", task)
    store.append_event("run-target-rebind", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-target-rebind",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )
    rebound = task.model_copy(
        update={
            "target": new_target,
            "metadata": {
                **task.metadata,
                "scope_targets": [new_target],
                "target_lifecycle_handle": handle(new_target, 2),
            },
        }
    )

    updated = store.rebind_run_ephemeral_target("run-target-rebind", rebound)
    assert updated.target == new_target
    assert store.task("run-target-rebind").metadata[
        "target_lifecycle_handle"
    ]["generation"] == 2

    widened = rebound.model_copy(
        update={
            "capability_packs": ("ctf", "web-api"),
            "target": "http://172.30.0.10:8080",
            "metadata": {
                **rebound.metadata,
                "scope_targets": ["http://172.30.0.10:8080"],
                "target_lifecycle_handle": handle(
                    "http://172.30.0.10:8080",
                    3,
                ),
            },
        }
    )
    with pytest.raises(RunIdentityConflict, match="capability_packs"):
        store.rebind_run_ephemeral_target("run-target-rebind", widened)
    assert store.task("run-target-rebind").metadata[
        "target_lifecycle_handle"
    ]["generation"] == 2


def test_lease_enforces_one_active_writer(tmp_path: Path) -> None:
    store = _store(tmp_path)
    lease = store.acquire_lease("run-1", "worker-a")

    with pytest.raises(LeaseConflict):
        store.acquire_lease("run-1", "worker-b")
    with pytest.raises(LeaseConflict):
        store.append_event(
            "run-1",
            RunEventType.RUN_STARTED,
            {"owner": "worker-b"},
            idempotency_key="wrong-owner",
            lease=lease.model_copy(update={"owner_id": "worker-b"}),
        )

    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"owner": "worker-a"},
        idempotency_key="right-owner",
        lease=lease,
    )
    store.release_lease(lease)
    replacement = store.acquire_lease("run-1", "worker-b")
    assert replacement.owner_id == "worker-b"


def test_renewed_owner_can_continue_but_previous_owner_cannot_write_after_takeover(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    first = store.acquire_lease("run-1", "worker-a")
    renewed = store.acquire_lease("run-1", "worker-a")
    assert renewed.revision == first.revision
    assert renewed.expires_at >= first.expires_at

    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"owner": "worker-a"},
        idempotency_key="worker-a-after-renew",
        lease=first,
    )
    store.release_lease(renewed)
    replacement = store.acquire_lease("run-1", "worker-b")
    assert replacement.owner_id == "worker-b"

    with pytest.raises(LeaseConflict):
        store.append_event(
            "run-1",
            RunEventType.MODEL_DECISION,
            {"owner": "worker-a"},
            idempotency_key="stale-worker-a",
            lease=first,
        )


def test_takeover_increments_fencing_revision_and_rejects_stale_token(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import agent.runtime.event_store as event_store_module

    store = _store(tmp_path)
    base = datetime(2026, 12, 18, tzinfo=timezone.utc)
    monkeypatch.setattr(event_store_module, "_utc_now", lambda: base)
    old = store.acquire_lease("run-1", "worker-a", ttl_seconds=10)
    monkeypatch.setattr(
        event_store_module,
        "_utc_now",
        lambda: base + timedelta(seconds=20),
    )
    takeover = store.acquire_lease("run-1", "worker-b", ttl_seconds=10)

    assert takeover.revision == old.revision + 1
    with pytest.raises(LeaseConflict):
        store.append_event(
            "run-1",
            RunEventType.RUN_STARTED,
            {"owner": "worker-b", "stale": True},
            idempotency_key="stale-epoch-same-owner-name",
            lease=old.model_copy(update={"owner_id": "worker-b"}),
        )


def test_expired_owner_can_continue_until_another_worker_takes_over(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import agent.runtime.event_store as event_store_module

    store = _store(tmp_path)
    base = datetime(2026, 12, 18, tzinfo=timezone.utc)
    monkeypatch.setattr(event_store_module, "_utc_now", lambda: base)
    old = store.acquire_lease("run-1", "worker-a", ttl_seconds=10)
    monkeypatch.setattr(
        event_store_module,
        "_utc_now",
        lambda: base + timedelta(seconds=20),
    )

    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"owner": "worker-a-after-sleep"},
        idempotency_key="same-owner-after-expiry",
        lease=old,
    )

    replacement = store.acquire_lease("run-1", "worker-b", ttl_seconds=10)
    assert replacement.owner_id == "worker-b"
    with pytest.raises(LeaseConflict):
        store.append_event(
            "run-1",
            RunEventType.MODEL_DECISION,
            {"owner": "stale-worker-a"},
            idempotency_key="stale-owner-after-takeover",
            lease=old,
        )
