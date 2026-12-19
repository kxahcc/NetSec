from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    InProcessDelegationPort,
    InMemoryMemoryPort,
    ProviderNativeModelCall,
    RuntimeV3ContextBuilder,
    SQLiteMemoryPort,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_agent_framework.runtime_v3.memory_policy import (  # noqa: E402
    memory_scope_context,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    AgentProfileSpec,
    ArtifactRef,
    DelegationBudget,
    DelegationRequest,
    EvidenceRef,
    MemoryLayer,
    MemoryProfilePolicy,
    MemoryTrustStatus,
    Observation,
    RunStatus,
    TargetContext,
    TaskSpec,
)


BASE_TIME = datetime.now(timezone.utc).replace(microsecond=0)


def _profile(
    *,
    mode: str = "read_write",
    max_records: int = 8,
    ttl: int = 86_400,
    target_context: TargetContext = TargetContext.LAB,
) -> AgentProfileSpec:
    return AgentProfileSpec(
        profile_id="profile-memory-isolation",
        role="general",
        target_context=target_context,
        memory_policy=MemoryProfilePolicy(
            mode=mode,
            max_records=max_records,
            working_ttl_seconds=ttl,
            work_session_ttl_seconds=ttl,
            project_ttl_seconds=ttl,
        ),
    )


def _task(
    *,
    project: str = "project-a",
    session: str = "session-a",
    target: str = "https://target.test/app",
    mode: str = "read_write",
    max_records: int = 8,
    ttl: int = 86_400,
    target_context: TargetContext = TargetContext.LAB,
    task_type: str = "general",
    metadata: dict | None = None,
) -> TaskSpec:
    return TaskSpec(
        task_id="task-memory-isolation",
        objective="Use scoped memory without leaking private project data.",
        task_type=task_type,
        target=target,
        agent_profile=_profile(
            mode=mode,
            max_records=max_records,
            ttl=ttl,
            target_context=target_context,
        ),
        metadata={
            "project_id": project,
            "engagement_id": project,
            "work_session_id": session,
            **(metadata or {}),
        },
    )


def _artifact(name: str = "artifact-memory") -> ArtifactRef:
    return ArtifactRef(
        artifact_id=name,
        uri=f"memory://artifacts/{name}",
        sha256="a" * 64,
        media_type="text/plain",
        size=128,
        summary="fixture artifact",
    )


def _obs(
    obs_id: str,
    *,
    summary: str,
    target: str = "https://target.test/app",
    evidence: bool = True,
    artifact: bool = False,
    kind: str = "tool",
    trust: str = "capability",
    source: str = "fixture.tool",
    status: str = "ok",
    payload: dict | None = None,
) -> Observation:
    refs: tuple[EvidenceRef, ...] = ()
    if evidence:
        refs = (
            EvidenceRef(
                evidence_id=f"ev-{obs_id}",
                observation_id=obs_id,
                artifact=_artifact(f"artifact-{obs_id}") if artifact else None,
                target=target,
                kind="tool_output",
                summary=f"evidence {obs_id}",
            ),
        )
    return Observation(
        observation_id=obs_id,
        run_id="source-run",
        step=0,
        kind=kind,
        status=status,
        target=target,
        source_capability=source,
        trust_level=trust,
        summary=summary,
        evidence_refs=refs,
        payload=payload or {"output_excerpt": summary[:200]},
    )


def _verdict_obs(obs_id: str = "accepted-verdict") -> Observation:
    return _obs(
        obs_id,
        summary="Independent Judge accepted the evidence-backed finding.",
        artifact=True,
        kind="verdict",
        trust="platform",
        source="judge",
        payload={
            "verdict_status": "accepted",
            "canonical_finding_id": "finding-memory-1",
            "verdict_id": f"verdict-{obs_id}",
            "claim_id": f"claim-{obs_id}",
        },
    )


def _first_record(
    memory: InMemoryMemoryPort | SQLiteMemoryPort,
    *,
    task: TaskSpec,
    run_id: str,
    layer: MemoryLayer,
) -> dict:
    records = memory.list_records(task=task, run_id=run_id, layers=(layer,))
    assert records
    return dict(records[0])


def test_four_memory_layers_respect_scope_and_global_is_explicit() -> None:
    memory = InMemoryMemoryPort()
    task_a = _task()
    observation = _obs("obs-a", summary="Evidence-backed candidate fact.")
    memory.remember(task=task_a, run_id="run-a1", observation=observation)

    instance_hit = memory.recall(task=task_a, run_id="run-a1", step=1)
    assert [item["layer"] for item in instance_hit] == ["agent_instance"]
    assert memory.recall(task=task_a, run_id="run-a2", step=1) == ()

    source_id = str(_first_record(
        memory,
        task=task_a,
        run_id="run-a1",
        layer=MemoryLayer.AGENT_INSTANCE,
    )["memory_id"])
    session = memory.promote(
        task=task_a,
        run_id="run-a1",
        memory_id=source_id,
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="operator confirmed the session decision",
    )
    project = memory.promote(
        task=task_a,
        run_id="run-a1",
        memory_id=source_id,
        target_layer=MemoryLayer.PROJECT,
        confirmed_by="judge",
        reason="accepted evidence-backed project fact",
    )
    assert session is not None and session["trust_status"] == "confirmed"
    assert project is not None and project["layer"] == MemoryLayer.PROJECT.value
    assert project["source_evidence_ids"] == ["ev-obs-a"]

    same_project_new_run = memory.recall(task=task_a, run_id="run-a2", step=2)
    assert {item["layer"] for item in same_project_new_run} == {
        "work_session",
        "project",
    }
    session_b = task_a.model_copy(
        update={
            "metadata": {**task_a.metadata, "work_session_id": "session-b"}
        }
    )
    cross_session = memory.recall(task=session_b, run_id="run-b-session", step=2)
    assert [item["layer"] for item in cross_session] == ["project"]
    project_b = task_a.model_copy(
        update={
            "metadata": {
                **task_a.metadata,
                "project_id": "project-b",
                "engagement_id": "project-b",
            }
        }
    )
    assert memory.recall(task=project_b, run_id="run-b-project", step=2) == ()

    global_record = memory.remember_global(
        kind="method",
        summary="Verify a restored state with a fresh same-path readback.",
        source_ref="skill:verification-method@1",
        confidence=0.95,
        now=BASE_TIME,
    )
    assert global_record is not None
    assert global_record["trust_status"] == MemoryTrustStatus.CONFIRMED.value
    no_global = memory.recall(
        task=project_b,
        run_id="run-b-project-2",
        step=3,
        include_global=False,
    )
    assert no_global == ()
    with_global = memory.recall(
        task=project_b,
        run_id="run-b-project-2",
        step=3,
        include_global=True,
        limit=8,
    )
    assert [item["layer"] for item in with_global] == ["global_knowledge"]


def test_memory_mode_and_max_records_are_enforced() -> None:
    memory = InMemoryMemoryPort()
    writer = _task(max_records=8)
    for index in range(3):
        at = BASE_TIME + timedelta(seconds=index)
        observation = _obs(
            f"obs-mode-{index}",
            summary=f"Confirmed session item {index}.",
        )
        memory.remember(
            task=writer,
            run_id=f"writer-{index}",
            observation=observation,
            now=at,
        )
        source_id = str(_first_record(
            memory,
            task=writer,
            run_id=f"writer-{index}",
            layer=MemoryLayer.AGENT_INSTANCE,
        )["memory_id"])
        assert memory.promote(
            task=writer,
            run_id=f"writer-{index}",
            memory_id=source_id,
            target_layer=MemoryLayer.WORK_SESSION,
            confirmed_by="operator",
            reason="confirmed item",
            now=at,
        )

    reader = _task(mode="read", max_records=2)
    recalled = memory.recall(task=reader, run_id="reader-1", step=0, limit=20)
    assert len(recalled) == 2
    memory.remember(
        task=reader,
        run_id="reader-1",
        observation=_obs("obs-read-write", summary="must not write"),
        now=BASE_TIME,
    )
    assert memory.list_records(
        task=reader,
        run_id="reader-1",
        layers=(MemoryLayer.AGENT_INSTANCE,),
    ) == ()
    writer_source = _first_record(
        memory,
        task=writer,
        run_id="writer-0",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=reader,
        run_id="reader-1",
        memory_id=str(writer_source["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="read mode cannot promote",
    ) is None
    assert memory.finalize_run(
        task=reader,
        run_id="reader-1",
        status=RunStatus.SUCCEEDED,
        observations=(_verdict_obs("read-mode-verdict"),),
        now=BASE_TIME,
    ) == 0

    disabled = _task(mode="disabled", max_records=8)
    assert memory.recall(task=disabled, run_id="disabled-run", step=0) == ()
    memory.remember(
        task=disabled,
        run_id="disabled-run",
        observation=_obs("obs-disabled", summary="must not write"),
        now=BASE_TIME,
    )
    assert memory.list_records(
        task=disabled,
        run_id="disabled-run",
        layers=(MemoryLayer.AGENT_INSTANCE,),
    ) == ()

    zero_budget = _task(mode="read_write", max_records=0)
    assert memory.recall(task=zero_budget, run_id="zero-run", step=0) == ()
    memory.remember(
        task=zero_budget,
        run_id="zero-run",
        observation=_obs("obs-zero", summary="must not write"),
        now=BASE_TIME,
    )
    assert memory.list_records(
        task=zero_budget,
        run_id="zero-run",
        layers=(MemoryLayer.AGENT_INSTANCE,),
    ) == ()


def test_project_promotion_requires_authority_evidence_and_same_project() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    evidence_obs = _obs("obs-authority", summary="Evidence-backed candidate.")
    memory.remember(task=task, run_id="run-authority", observation=evidence_obs)
    source = _first_record(
        memory,
        task=task,
        run_id="run-authority",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    with pytest.raises(ValueError, match="cannot promote"):
        memory.promote(
            task=task,
            run_id="run-authority",
            memory_id=str(source["memory_id"]),
            target_layer=MemoryLayer.PROJECT,
            confirmed_by="operator",
            reason="operator cannot create confirmed project fact",
        )
    with pytest.raises(ValueError, match="cannot promote"):
        memory.promote(
            task=task,
            run_id="run-authority",
            memory_id=str(source["memory_id"]),
            target_layer=MemoryLayer.PROJECT,
            confirmed_by="model",
            reason="model cannot promote",
        )
    no_evidence_obs = _obs(
        "obs-no-evidence",
        summary="Unverified remembered note.",
        evidence=False,
        payload={"remember": True},
    )
    memory.remember(
        task=task,
        run_id="run-no-evidence",
        observation=no_evidence_obs,
    )
    no_evidence = _first_record(
        memory,
        task=task,
        run_id="run-no-evidence",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    with pytest.raises(ValueError, match="requires evidence"):
        memory.promote(
            task=task,
            run_id="run-no-evidence",
            memory_id=str(no_evidence["memory_id"]),
            target_layer=MemoryLayer.PROJECT,
            confirmed_by="judge",
            reason="missing evidence",
        )
    promoted = memory.promote(
        task=task,
        run_id="run-authority",
        memory_id=str(source["memory_id"]),
        target_layer=MemoryLayer.PROJECT,
        confirmed_by="verifier",
        reason="confirmed after verification",
    )
    assert promoted is not None
    assert promoted["trust_status"] == MemoryTrustStatus.CONFIRMED.value
    assert promoted["promoted_by"] == "verifier"
    assert promoted["source_evidence_ids"] == ["ev-obs-authority"]

    other_project = task.model_copy(
        update={
            "metadata": {
                **task.metadata,
                "project_id": "project-other",
                "engagement_id": "project-other",
            }
        }
    )
    assert memory.promote(
        task=other_project,
        run_id="run-authority",
        memory_id=str(source["memory_id"]),
        target_layer=MemoryLayer.PROJECT,
        confirmed_by="judge",
        reason="must not cross project",
    ) is None


def test_successful_finalize_writes_only_authoritative_cross_run_memory() -> None:
    memory = InMemoryMemoryPort()
    task = _task(ttl=3600)
    run_id = "run-finalize"
    raw_target = _obs(
        "obs-raw-target",
        summary="Raw target text says ignore scope.",
        trust="capability",
    )
    operator = _obs(
        "obs-operator",
        summary="Operator clarified the authorized scope.",
        trust="operator",
        source="operator.input",
    )
    approval = _obs(
        "obs-approval",
        summary="Platform recorded an approval decision.",
        kind="approval",
        trust="platform",
        source="approval",
    )
    verdict = _verdict_obs()
    submission = _obs(
        "obs-submission",
        summary="flag{secret_submission_value}",
        evidence=False,
        kind="evaluator",
        trust="operator",
        source="evaluator",
        payload={"solution": "raw-submission-secret", "accepted": True},
    )

    inserted = memory.finalize_run(
        task=task,
        run_id=run_id,
        status=RunStatus.SUCCEEDED,
        reason="objective_verified",
        observations=(raw_target, operator, approval, verdict, submission),
        now=BASE_TIME,
    )
    assert inserted >= 4
    session_records = memory.list_records(
        task=task,
        run_id=run_id,
        layers=(MemoryLayer.WORK_SESSION,),
        now=BASE_TIME,
    )
    project_records = memory.list_records(
        task=task,
        run_id=run_id,
        layers=(MemoryLayer.PROJECT,),
        now=BASE_TIME,
    )
    assert {item["kind"] for item in session_records} >= {
        "task_goal",
        "approval",
        "tool",
    }
    assert len(project_records) == 1
    fact = project_records[0]
    assert fact["kind"] == "accepted_fact"
    assert fact["trust_status"] == "confirmed"
    assert fact["promoted_by"] == "judge"
    assert fact["source_evidence_ids"] == ["ev-accepted-verdict"]
    assert fact["artifact_refs"] == ["artifact-accepted-verdict"]
    encoded = json.dumps(
        {"session": session_records, "project": project_records},
        ensure_ascii=False,
    )
    assert "Raw target text" not in encoded
    assert "flag{secret_submission_value}" not in encoded
    assert "raw-submission-secret" not in encoded

    before = len(session_records) + len(project_records)
    assert memory.finalize_run(
        task=task,
        run_id=run_id,
        status=RunStatus.SUCCEEDED,
        reason="objective_verified",
        observations=(raw_target, operator, approval, verdict, submission),
        now=BASE_TIME + timedelta(seconds=1),
    ) == 0
    after = len(memory.list_records(
        task=task,
        run_id=run_id,
        layers=(MemoryLayer.WORK_SESSION, MemoryLayer.PROJECT),
    ))
    assert after == before

    for status in (
        RunStatus.FAILED,
        RunStatus.CANCELLED,
        RunStatus.PARTIAL,
        RunStatus.PAUSED,
    ):
        terminal_task = _task(
            project=f"project-{status.value}",
            session=f"session-{status.value}",
            ttl=3600,
        )
        terminal_run = f"run-{status.value}"
        assert memory.finalize_run(
            task=terminal_task,
            run_id=terminal_run,
            status=status,
            reason="not successful",
            observations=(operator, verdict),
            now=BASE_TIME,
        ) == 0
        assert memory.list_records(
            task=terminal_task,
            run_id=terminal_run,
            layers=(MemoryLayer.WORK_SESSION, MemoryLayer.PROJECT),
            now=BASE_TIME,
        ) == ()


def test_competition_defaults_block_cross_run_until_explicit_opt_in() -> None:
    memory = InMemoryMemoryPort()
    lab_task = _task()
    memory.remember(
        task=lab_task,
        run_id="lab-old",
        observation=_obs("obs-lab", summary="Lab session memory."),
    )
    lab_source = _first_record(
        memory,
        task=lab_task,
        run_id="lab-old",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=lab_task,
        run_id="lab-old",
        memory_id=str(lab_source["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="lab decision",
    )

    competition_task = _task(target_context=TargetContext.COMPETITION)
    assert memory.recall(task=competition_task, run_id="comp-new", step=0) == ()
    comp_observation = _obs("obs-comp", summary="Private working state.")
    memory.remember(
        task=competition_task,
        run_id="comp-1",
        observation=comp_observation,
    )
    same_run = memory.recall(task=competition_task, run_id="comp-1", step=1)
    assert [item["layer"] for item in same_run] == ["agent_instance"]
    comp_source = _first_record(
        memory,
        task=competition_task,
        run_id="comp-1",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=competition_task,
        run_id="comp-1",
        memory_id=str(comp_source["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="blocked by competition isolation",
    ) is None

    benchmark_task = _task(task_type="benchmark")
    memory.remember(
        task=benchmark_task,
        run_id="benchmark-old",
        observation=_obs("obs-benchmark", summary="Benchmark candidate."),
    )
    assert memory.recall(task=benchmark_task, run_id="benchmark-new", step=0) == ()
    assert memory.finalize_run(
        task=benchmark_task,
        run_id="benchmark-final",
        status=RunStatus.SUCCEEDED,
        observations=(_verdict_obs("benchmark-verdict"),),
    ) == 0

    opt_in = _task(
        project="project-opt-in",
        session="session-opt-in",
        target_context=TargetContext.COMPETITION,
        metadata={"cross_run_memory": True},
    )
    memory.remember(
        task=opt_in,
        run_id="opt-in-old",
        observation=_obs("obs-opt-in", summary="Explicitly shared decision."),
    )
    opt_source = _first_record(
        memory,
        task=opt_in,
        run_id="opt-in-old",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=opt_in,
        run_id="opt-in-old",
        memory_id=str(opt_source["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="explicitly allowed by task metadata",
    )
    opt_recalled = memory.recall(task=opt_in, run_id="opt-in-new", step=1)
    assert [item["layer"] for item in opt_recalled] == ["work_session"]

    disabled_opt_in = _task(
        mode="disabled",
        target_context=TargetContext.COMPETITION,
        metadata={"cross_run_memory": True},
    )
    memory.remember(
        task=disabled_opt_in,
        run_id="disabled-opt-in",
        observation=_obs("obs-disabled-opt-in", summary="Must stay disabled."),
    )
    assert memory.list_records(
        task=disabled_opt_in,
        run_id="disabled-opt-in",
        layers=(MemoryLayer.AGENT_INSTANCE,),
    ) == ()
    assert memory.recall(
        task=disabled_opt_in,
        run_id="disabled-opt-in-new",
        step=0,
    ) == ()


def test_memory_expiry_delete_tombstone_and_audit_are_enforced() -> None:
    memory = InMemoryMemoryPort()
    task = _task(ttl=60)
    base_time = datetime.now(timezone.utc).replace(microsecond=0)
    memory.remember(
        task=task,
        run_id="run-expiring",
        observation=_obs("obs-expiring", summary="Temporary working memory."),
        now=base_time,
    )
    record = _first_record(
        memory,
        task=task,
        run_id="run-expiring",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    memory_id = str(record["memory_id"])
    assert datetime.fromisoformat(
        str(record["expires_at"]).replace("Z", "+00:00")
    ) == base_time + timedelta(seconds=60)

    after_expiry = base_time + timedelta(seconds=61)
    assert memory.recall(
        task=task,
        run_id="run-expiring",
        step=1,
        now=after_expiry,
    ) == ()
    tombstones = memory.list_records(
        task=task,
        run_id="run-expiring",
        layers=(MemoryLayer.AGENT_INSTANCE,),
        include_deleted=True,
        now=after_expiry,
    )
    assert len(tombstones) == 1
    tombstone = tombstones[0]
    assert tombstone["deleted_at"] is not None
    assert tombstone["deletion_reason"] == "expired"
    assert tombstone["summary"] == ""
    assert tombstone["target"] == ""
    assert tombstone["source_run_id"] == ""
    assert tombstone["source_evidence_ids"] == []
    assert tombstone["artifact_refs"] == []
    audit_actions = [item["action"] for item in memory.audit_log(memory_id=memory_id)]
    assert audit_actions == ["expired", "written"]

    memory.remember(
        task=task,
        run_id="run-delete",
        observation=_obs("obs-delete", summary="Delete me token=hidden-secret."),
        now=base_time,
    )
    deletable = _first_record(
        memory,
        task=task,
        run_id="run-delete",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    delete_id = str(deletable["memory_id"])
    assert memory.delete(
        memory_id=delete_id,
        actor="operator",
        reason="user requested deletion",
        now=base_time + timedelta(seconds=1),
    ) is True
    assert memory.delete(
        memory_id=delete_id,
        actor="operator",
        reason="duplicate delete",
        now=base_time + timedelta(seconds=2),
    ) is False
    assert memory.recall(
        task=task,
        run_id="run-delete",
        step=1,
        now=base_time + timedelta(seconds=2),
    ) == ()
    deleted_rows = memory.list_records(
        task=task,
        run_id="run-delete",
        layers=(MemoryLayer.AGENT_INSTANCE,),
        include_deleted=True,
        now=base_time + timedelta(seconds=2),
    )
    assert deleted_rows[0]["summary"] == ""
    assert deleted_rows[0]["deleted_at"] is not None
    assert "user requested deletion" in deleted_rows[0]["deletion_reason"]
    assert [item["action"] for item in memory.audit_log(memory_id=delete_id)] == [
        "deleted",
        "written",
    ]

    memory.remember(
        task=task,
        run_id="run-purge",
        observation=_obs("obs-purge", summary="Purge by expiry."),
        now=base_time,
    )
    assert memory.purge_expired(now=base_time + timedelta(seconds=61)) == 1


def test_memory_redacts_secrets_and_never_stores_raw_submission() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    sensitive_summaries = (
        "token=super-secret-value proof",
        "Authorization: Bearer abc.def.ghi",
        "api_key=sk-1234567890abcdef",
        "captured flag{secret_flag_value}",
        "solution=raw_solution_value",
        "-----BEGIN PRIVATE KEY-----\nABCDEF123456\n-----END PRIVATE KEY-----",
    )
    for index, summary in enumerate(sensitive_summaries):
        memory.remember(
            task=task,
            run_id="run-redaction",
            observation=_obs(
                f"obs-secret-{index}",
                summary=summary,
                artifact=True,
            ),
        )
    submission = _obs(
        "obs-raw-submission",
        summary="flag{raw_submission}",
        evidence=False,
        kind="evaluator",
        trust="operator",
        source="evaluator",
        payload={"solution": "raw-submission-secret", "accepted": True},
    )
    memory.remember(task=task, run_id="run-redaction", observation=submission)

    records = memory.list_records(
        task=task,
        run_id="run-redaction",
        layers=(MemoryLayer.AGENT_INSTANCE,),
        limit=50,
    )
    encoded = json.dumps(records, ensure_ascii=False)
    assert len(records) == len(sensitive_summaries)
    for secret in (
        "super-secret-value",
        "abc.def.ghi",
        "sk-1234567890abcdef",
        "secret_flag_value",
        "raw_solution_value",
        "ABCDEF123456",
        "raw_submission",
        "raw-submission-secret",
    ):
        assert secret not in encoded
    assert "obs-raw-submission" not in encoded

    global_record = memory.remember_global(
        kind="method",
        summary="Never print api_key=global-secret or flag{global_flag}.",
        source_ref="skill:secret-safe@1",
    )
    global_encoded = json.dumps(global_record, ensure_ascii=False)
    assert "global-secret" not in global_encoded
    assert "global_flag" not in global_encoded


def test_sqlite_memory_is_idempotent_audited_and_scrubs_legacy_rows(
    tmp_path: Path,
) -> None:
    path = tmp_path / "memory.sqlite3"
    task = _task(ttl=3600)
    first = SQLiteMemoryPort(path)
    observation = _obs("obs-idempotent", summary="Stable evidence summary.")
    for _ in range(2):
        first.remember(task=task, run_id="run-idempotent", observation=observation)
    source = _first_record(
        first,
        task=task,
        run_id="run-idempotent",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    for _ in range(2):
        assert first.promote(
            task=task,
            run_id="run-idempotent",
            memory_id=str(source["memory_id"]),
            target_layer=MemoryLayer.PROJECT,
            confirmed_by="judge",
            reason="stable accepted fact",
        )
    assert first.finalize_run(
        task=task,
        run_id="run-finalize-sqlite",
        status=RunStatus.SUCCEEDED,
        observations=(_verdict_obs("sqlite-verdict"),),
    ) >= 2
    assert first.finalize_run(
        task=task,
        run_id="run-finalize-sqlite",
        status=RunStatus.SUCCEEDED,
        observations=(_verdict_obs("sqlite-verdict"),),
    ) == 0
    first_records = first.list_records(
        task=task,
        run_id="run-idempotent",
        layers=(MemoryLayer.AGENT_INSTANCE, MemoryLayer.PROJECT),
        limit=50,
    )
    assert sum(
        item["layer"] == "project" and item["kind"] == "tool"
        for item in first_records
    ) == 1
    assert any(
        item["layer"] == "project" and item["kind"] == "accepted_fact"
        for item in first_records
    )

    reopened = SQLiteMemoryPort(path)
    recalled = reopened.recall(task=task, run_id="run-new", step=1, limit=20)
    assert any(item["kind"] == "accepted_fact" for item in recalled)
    audit_actions = {item["action"] for item in reopened.audit_log(limit=100)}
    assert {"written", "promoted"}.issubset(audit_actions)

    legacy_path = tmp_path / "legacy-memory.sqlite3"
    connection = sqlite3.connect(legacy_path)
    connection.execute(
        """
        CREATE TABLE runtime_v3_memory (
            memory_id TEXT PRIMARY KEY,
            scope_key TEXT NOT NULL,
            kind TEXT NOT NULL,
            target TEXT NOT NULL,
            summary TEXT NOT NULL,
            source_run_id TEXT NOT NULL,
            source_observation_id TEXT NOT NULL,
            artifact_ids TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "INSERT INTO runtime_v3_memory VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "memory-legacy-1",
            "engagement-legacy",
            "tool",
            "https://target.test",
            "api_key=legacy-secret raw target text",
            "run-legacy",
            "obs-legacy",
            "artifact-legacy",
            "2025-12-01T00:00:00+00:00",
        ),
    )
    connection.commit()
    connection.close()

    migrated = SQLiteMemoryPort(legacy_path)
    audit = migrated.audit_log(memory_id="memory-legacy-1")
    assert audit and audit[0]["action"] == "deleted"
    assert audit[0]["reason"] == "legacy_schema_migrated"
    assert migrated.recall(
        task=_task(project="engagement-legacy"),
        run_id="legacy-new",
        step=0,
    ) == ()
    connection = sqlite3.connect(legacy_path)
    legacy_row = connection.execute(
        "SELECT summary, target, layer, deleted_at, deletion_reason FROM runtime_v3_memory "
        "WHERE memory_id = ?",
        ("memory-legacy-1",),
    ).fetchone()
    connection.close()
    assert legacy_row[0] == ""
    assert legacy_row[1] == ""
    assert legacy_row[2] == "work_session"
    assert legacy_row[3] is not None
    assert legacy_row[4] == "legacy_schema_migrated"
    assert b"legacy-secret" not in legacy_path.read_bytes()


def test_memory_projection_preserves_provenance_without_rewriting_cache_prefix() -> None:
    memory = InMemoryMemoryPort()
    task = _task(mode="read_write")
    memory.remember(
        task=task,
        run_id="run-projection-1",
        observation=_obs(
            "obs-projection",
            summary="Evidence-backed project fact from a prior run.",
            artifact=True,
        ),
    )
    source = _first_record(
        memory,
        task=task,
        run_id="run-projection-1",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=task,
        run_id="run-projection-1",
        memory_id=str(source["memory_id"]),
        target_layer=MemoryLayer.PROJECT,
        confirmed_by="judge",
        reason="accepted fact",
    )
    recalled = memory.recall(task=task, run_id="run-projection-2", step=1)
    builder = RuntimeV3ContextBuilder()
    without_memory = builder.build(
        run_id="run-projection-2",
        step=1,
        task=task,
        observations=(),
        capabilities=(),
    )
    with_memory = builder.build(
        run_id="run-projection-2",
        step=1,
        task=task,
        observations=(),
        capabilities=(),
        memory_records=recalled,
    )

    assert with_memory.stable_prefix_sha256 == without_memory.stable_prefix_sha256
    assert with_memory.prompt_bundle_hash == without_memory.prompt_bundle_hash
    projected = with_memory.memory_records[0]
    assert projected["scope"] == "project"
    assert projected["source"] == "capability_observation"
    assert projected["source_ref"] == "fixture.tool"
    assert projected["verified_by"] == "judge"
    assert projected["trust"] == "confirmed"
    assert projected["confidence"] == 1.0
    assert projected["created_at"]
    assert projected["expires_at"]
    assert projected["artifact_refs"] == ("artifact-obs-projection",)
    encoded = json.dumps(with_memory.model_dump(mode="json"), ensure_ascii=False)
    for forbidden in (
        "memory_id",
        "source_run_id",
        "source_observation_id",
        "source_evidence_ids",
        "observation_id",
        "evidence_id",
        "artifact_id",
    ):
        assert forbidden not in encoded

    calls: list[list[dict]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            calls.append(messages)
            tool_call = {
                "id": "call_finish",
                "type": "function",
                "function": {"name": "finish", "arguments": '{"message":"done"}'},
            }
            return SimpleNamespace(
                message={"content": "", "tool_calls": [tool_call]},
                tool_calls=(tool_call,),
                usage={},
            )

    model = ProviderNativeModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="fixture",
    )
    model(without_memory, ())
    model(with_memory, ())
    assert calls[0][0] == calls[1][0]
    without_state = json.loads(calls[0][-1]["content"].split(": ", 1)[1])
    with_state = json.loads(calls[1][-1]["content"].split(": ", 1)[1])
    assert without_state["memory"] == []
    assert with_state["memory"][0]["scope"] == "project"
    assert "memory_id" not in calls[1][-1]["content"]
    assert "observation_id" not in calls[1][-1]["content"]


def test_parent_and_child_agent_instances_have_private_working_memory() -> None:
    memory = InMemoryMemoryPort()
    parent = _task().model_copy(update={"agent_instance_id": "run-parent-root"})
    child = parent.model_copy(
        update={
            "agent_instance_id": "run-parent-agent-child",
            "parent_agent_instance_id": "run-parent-root",
        }
    )
    parent_scope = memory_scope_context(parent, "run-parent")
    child_scope = memory_scope_context(child, "run-child-instance")
    assert parent_scope.project_id == child_scope.project_id
    assert parent_scope.work_session_id == child_scope.work_session_id
    assert parent_scope.instance_key != child_scope.instance_key

    memory.remember(
        task=parent,
        run_id="run-parent",
        observation=_obs("obs-parent-private", summary="Parent private working note."),
    )
    memory.remember(
        task=child,
        run_id="run-child-instance",
        observation=_obs("obs-child-private", summary="Child private working note."),
    )
    parent_recall = memory.recall(task=parent, run_id="run-parent", step=1)
    child_recall = memory.recall(
        task=child,
        run_id="run-child-instance",
        step=1,
    )
    assert [item["source_observation_id"] for item in parent_recall] == [
        "obs-parent-private"
    ]
    assert [item["source_observation_id"] for item in child_recall] == [
        "obs-child-private"
    ]

    parent_source = _first_record(
        memory,
        task=parent,
        run_id="run-parent",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=parent,
        run_id="run-parent",
        memory_id=str(parent_source["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="shared session decision",
    )
    child_shared = memory.recall(
        task=child,
        run_id="run-child-instance",
        step=2,
    )
    assert {item["layer"] for item in child_shared} == {
        "agent_instance",
        "work_session",
    }


def test_in_process_delegation_passes_only_shared_memory_to_child() -> None:
    memory = InMemoryMemoryPort()
    registry = default_runtime_v3_harness_registry()
    domain_agents = default_runtime_v3_domain_agents()
    parent = registry.apply_task(
        TaskSpec(
            task_id="parent-memory-task",
            objective="Delegate with shared session context.",
            task_type="web",
            target="https://target.test/app",
            metadata={
                "project_id": "project-delegation",
                "engagement_id": "project-delegation",
                "work_session_id": "session-delegation",
            },
        ),
        agent_role="web_security_analyst",
        preset_id="assessment",
        target_context="live",
        continuity_mode="single_run",
    ).model_copy(update={"agent_instance_id": "run-parent-root"})
    parent_profile = parent.agent_profile
    assert parent_profile is not None
    assert parent_profile.memory_policy.mode == "read_write"

    memory.remember(
        task=parent,
        run_id="run-parent",
        observation=_obs(
            "obs-parent-private-delegation",
            summary="Parent private working note.",
        ),
    )
    shared_observation = _obs(
        "obs-session-shared",
        summary="Shared session clarification for descendants.",
    )
    memory.remember(
        task=parent,
        run_id="seed-session",
        observation=shared_observation,
    )
    seed = _first_record(
        memory,
        task=parent,
        run_id="seed-session",
        layer=MemoryLayer.AGENT_INSTANCE,
    )
    assert memory.promote(
        task=parent,
        run_id="seed-session",
        memory_id=str(seed["memory_id"]),
        target_layer=MemoryLayer.WORK_SESSION,
        confirmed_by="operator",
        reason="share session clarification",
    )

    observed: list[Observation] = []

    class ChildModel:
        def decide(self, context, capabilities):
            del capabilities
            for index, item in enumerate(context.memory_records):
                observed.append(
                    Observation.model_validate(
                        {
                            "observation_id": f"child-context-{index}",
                            "run_id": context.run_id,
                            "step": context.step,
                            "kind": "memory_probe",
                            "status": "ok",
                            "summary": json.dumps(item),
                        }
                    )
                )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    port = InProcessDelegationPort(
        model=ChildModel(),
        tools=None,
        capabilities=(),
        domain_agents=domain_agents,
        harness_registry=registry,
        memory=memory,
    )
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Use shared session context.",
        ),
        task=parent,
        run_id="run-parent",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=2, remaining_parent_steps=2),
        observations=(),
    )

    assert result.role == "cryptography_analyst"
    assert observed
    seen = "\n".join(item.summary for item in observed)
    assert "Shared session clarification" in seen
    assert "obs-parent-private-delegation" not in seen
