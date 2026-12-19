from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    RuntimeV3ContextBuilder,
    RuntimeV3SQLiteStore,
    default_runtime_v3_harness_registry,
)
from netsec_agent_framework.runtime_v3.agent_instances import (  # noqa: E402
    RuntimeV3AgentInstanceResolver,
)
from netsec_agent_framework.runtime_v3.live_context import (  # noqa: E402
    model_visible_live_context,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    DelegationBudget,
    DelegationRequest,
    LiveContextPolicy,
    LiveMutationMode,
    LiveRawExecutionMode,
    RunEventType,
    RunStatus,
    TargetContext,
    TerminationReason,
)
from tests.unit.live_context_h52_support import (  # noqa: E402
    QueueModel,
    _capabilities,
    _kernel,
    _live_task,
    _policy,
    _runtime,
)
def test_live_conservative_policy_blocks_mutations_auth_raw_and_windows(
    tmp_path: Path,
) -> None:
    task = _live_task(None)
    runtime, handlers = _runtime(tmp_path)
    target = "https://app.example.test"

    read = runtime.execute(
        run_id="live-read",
        step=0,
        task=task,
        capability_id="fixture.http",
        arguments={"url": target, "method": "GET"},
    )
    assert read.status == "ok"
    assert read.payload["live_policy"]["mutation_mode"] == "read_only"

    for capability_id, arguments in (
        ("fixture.http", {"url": target, "method": "POST"}),
        ("fixture.write", {"url": target}),
        ("fixture.auth", {"url": target, "username": "u", "password": "p"}),
        ("fixture.raw", {}),
    ):
        blocked = runtime.execute(
            run_id="live-read",
            step=1,
            task=task,
            capability_id=capability_id,
            arguments=arguments,
        )
        assert blocked.status == "blocked", capability_id
        assert blocked.kind == "policy_blocked"
        assert blocked.trust_level == "platform"
    assert handlers.calls == {"fixture.http": 1}

    denied = _policy(
        policy_id="denied-pattern",
        methods=("GET", "HEAD", "OPTIONS"),
        scope=("https://app.example.test",),
        denied=("https://app.example.test/admin",),
    )
    denied_runtime, denied_handlers = _runtime(tmp_path / "denied")
    blocked = denied_runtime.execute(
        run_id="live-denied",
        step=0,
        task=_live_task(denied),
        capability_id="fixture.http",
        arguments={"url": "https://app.example.test/admin/users", "method": "GET"},
    )
    assert blocked.status == "blocked"
    assert "denied" in blocked.summary
    assert denied_handlers.calls == {}

    now = datetime.now(timezone.utc)
    expired = _policy(
        policy_id="expired-window",
        methods=("GET", "HEAD", "OPTIONS"),
        start=now - timedelta(hours=2),
        end=now - timedelta(hours=1),
    )
    expired_runtime, _ = _runtime(tmp_path / "expired")
    blocked = expired_runtime.execute(
        run_id="live-expired",
        step=0,
        task=_live_task(expired),
        capability_id="fixture.http",
        arguments={"url": target, "method": "GET"},
    )
    assert blocked.status == "blocked"
    assert "time window" in blocked.summary


def test_live_manual_policy_overrides_environment_auto_approval(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "approval.sqlite3")
    task = _live_task(
        _policy(mutation=LiveMutationMode.APPROVAL_REQUIRED)
    )
    target = "https://app.example.test"
    first_runtime, first_handlers = _runtime(tmp_path, auto_approve=True)
    first_kernel = _kernel(
        first_runtime,
        QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={"url": target},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.write",
                    arguments={"url": target},
                ),
            ]
        ),
        store,
        task=task,
    )
    first = first_kernel.run(task, run_id="live-manual-approval")

    assert first.status == RunStatus.PAUSED
    assert first.reason == TerminationReason.AWAITING_APPROVAL
    assert first_handlers.calls.get("fixture.write", 0) == 0
    approval = next(item for item in first.observations if item.kind == "approval")
    assert approval.payload["approval_status"] == "pending"
    assert approval.payload["approval_source"] == "operator"
    approval_id = str(approval.payload["approval_id"])
    assert first_kernel.decide_approval(
        "live-manual-approval",
        approval_id,
        approved=True,
    ).status == "approved"

    resumed_runtime, resumed_handlers = _runtime(tmp_path, auto_approve=True)
    resumed = _kernel(
        resumed_runtime,
        QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.write",
                    arguments={"url": target},
                ),
                AgentAction(kind=ActionKind.ASK, question="Pause after write."),
            ]
        ),
        store,
        task=task,
    ).run(task, run_id="live-manual-approval")
    assert resumed.status == RunStatus.PAUSED
    assert resumed_handlers.calls.get("fixture.write", 0) == 1
    decided = next(
        event
        for event in store.events("live-manual-approval")
        if event.event_type is RunEventType.APPROVAL_DECIDED
    )
    assert decided.payload["source"] == "operator"
    store.close()


def test_live_policy_enforces_method_score_auth_and_validates_contract(
    tmp_path: Path,
) -> None:
    target = "https://app.example.test"
    method_runtime, method_handlers = _runtime(tmp_path / "method")
    blocked_method = method_runtime.execute(
        run_id="live-method",
        step=0,
        task=_live_task(
            _policy(
                methods=("GET", "HEAD"),
                mutation=LiveMutationMode.AUTHORIZED,
            )
        ),
        capability_id="fixture.http",
        arguments={"url": target, "method": "POST"},
    )
    assert blocked_method.status == "blocked"
    assert "HTTP method POST" in blocked_method.summary
    assert method_handlers.calls == {}

    unknown_method_runtime, unknown_method_handlers = _runtime(
        tmp_path / "unknown-method"
    )
    blocked_unknown_method = unknown_method_runtime.execute(
        run_id="live-unknown-method",
        step=0,
        task=_live_task(
            _policy(
                methods=("GET", "HEAD"),
                mutation=LiveMutationMode.AUTHORIZED,
            )
        ),
        capability_id="fixture.http",
        arguments={"url": target, "method": "PROPFIND"},
    )
    assert blocked_unknown_method.status == "blocked"
    assert "HTTP method PROPFIND" in blocked_unknown_method.summary
    assert unknown_method_handlers.calls == {}

    empty_method_runtime, empty_method_handlers = _runtime(
        tmp_path / "empty-method"
    )
    blocked_empty_method = empty_method_runtime.execute(
        run_id="live-empty-method",
        step=0,
        task=_live_task(
            _policy(
                methods=("POST",),
                mutation=LiveMutationMode.AUTHORIZED,
            )
        ),
        capability_id="fixture.http",
        arguments={"url": target, "method": ""},
    )
    assert blocked_empty_method.status == "blocked"
    assert "HTTP method GET" in blocked_empty_method.summary
    assert empty_method_handlers.calls == {}

    resource_runtime, resource_handlers = _runtime(
        tmp_path / "resource-scope",
        resource_scopes=("s3://bucket",),
    )
    blocked_resource = resource_runtime.execute(
        run_id="live-resource-scope",
        step=0,
        task=_live_task(
            _policy(
                scope=("s3://bucket/allowed",),
                methods=("GET",),
            ),
            target="s3://bucket/secret",
        ),
        capability_id="fixture.resource",
        arguments={"resource": "s3://bucket/secret"},
    )
    assert blocked_resource.status == "blocked"
    assert "live policy allow scope" in blocked_resource.summary
    assert resource_handlers.calls == {}
    allowed_resource = resource_runtime.execute(
        run_id="live-resource-scope",
        step=1,
        task=_live_task(
            _policy(
                scope=("s3://bucket/allowed",),
                methods=("GET",),
            ),
            target="s3://bucket/allowed/item",
        ),
        capability_id="fixture.resource",
        arguments={"resource": "s3://bucket/allowed/item"},
    )
    assert allowed_resource.status == "ok"
    assert resource_handlers.calls == {"fixture.resource": 1}

    score_runtime, score_handlers = _runtime(tmp_path / "score")
    blocked_score = score_runtime.execute(
        run_id="live-score",
        step=0,
        task=_live_task(
            _policy(
                max_score=2,
                mutation=LiveMutationMode.AUTHORIZED,
            )
        ),
        capability_id="fixture.write",
        arguments={"url": target},
    )
    assert blocked_score.status == "blocked"
    assert "destructive score 3 exceeds" in blocked_score.summary
    assert score_handlers.calls == {}

    auth_runtime, auth_handlers = _runtime(tmp_path / "auth")
    blocked_auth = auth_runtime.execute(
        run_id="live-auth",
        step=0,
        task=_live_task(
            _policy(
                allow_auth=False,
                mutation=LiveMutationMode.AUTHORIZED,
            )
        ),
        capability_id="fixture.auth",
        arguments={"url": target, "username": "u", "password": "p"},
    )
    assert blocked_auth.status == "blocked"
    assert "authenticated testing is not allowed" in blocked_auth.summary
    assert auth_handlers.calls == {}

    with pytest.raises(ValueError, match="time window end"):
        LiveContextPolicy(
            policy_id="invalid-window",
            time_window_start=datetime.now(timezone.utc),
            time_window_end=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
    with pytest.raises(ValueError, match="invalid live policy denied pattern"):
        LiveContextPolicy(
            policy_id="invalid-pattern",
            denied_patterns=("[unterminated",),
        )


def test_live_raw_execution_mode_is_blocked_operator_gated_or_authorized(
    tmp_path: Path,
) -> None:
    blocked_policy = _policy(
        raw=LiveRawExecutionMode.BLOCKED,
        mutation=LiveMutationMode.AUTHORIZED,
    )
    blocked_runtime, blocked_handlers = _runtime(tmp_path / "raw-blocked")
    blocked = blocked_runtime.execute(
        run_id="raw-blocked",
        step=0,
        task=_live_task(blocked_policy),
        capability_id="fixture.raw",
        arguments={},
    )
    assert blocked.status == "blocked"
    assert "raw execution is blocked" in blocked.summary
    assert blocked_handlers.calls == {}

    manual_policy = _policy(
        raw=LiveRawExecutionMode.APPROVAL_REQUIRED,
        mutation=LiveMutationMode.AUTHORIZED,
    )
    manual_runtime, manual_handlers = _runtime(
        tmp_path / "raw-manual",
        auto_approve=True,
    )
    pending = manual_runtime.execute(
        run_id="raw-manual",
        step=0,
        task=_live_task(manual_policy),
        capability_id="fixture.raw",
        arguments={},
    )
    assert pending.status == "pending"
    assert pending.kind == "approval"
    assert pending.payload["approval_source"] == "operator"
    assert manual_handlers.calls == {}

    authorized_policy = _policy(
        raw=LiveRawExecutionMode.AUTHORIZED,
        mutation=LiveMutationMode.AUTHORIZED,
    )
    authorized_runtime, authorized_handlers = _runtime(tmp_path / "raw-authorized")
    executed = authorized_runtime.execute(
        run_id="raw-authorized",
        step=0,
        task=_live_task(authorized_policy),
        capability_id="fixture.raw",
        arguments={},
    )
    assert executed.status == "ok"
    assert executed.payload["approval_source"] == "platform_policy"
    assert authorized_handlers.calls == {"fixture.raw": 1}


def test_live_authorized_mutation_still_requires_baseline_cleanup_and_readback(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "live-cleanup.sqlite3")
    task = _live_task(
        _policy(mutation=LiveMutationMode.AUTHORIZED)
    )
    target = "https://app.example.test"
    runtime, handlers = _runtime(tmp_path, auto_approve=False)
    result = _kernel(
        runtime,
        QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.write",
                    arguments={"url": target},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={"url": target},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.write",
                    arguments={"url": target},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.rollback",
                    arguments={"url": target},
                ),
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={"url": target},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="cleaned and verified"),
            ]
        ),
        store,
        task=task,
    ).run(task, run_id="live-authorized-cleanup")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert handlers.calls == {
        "fixture.read": 2,
        "fixture.write": 1,
        "fixture.rollback": 1,
    }
    events = store.events("live-authorized-cleanup")
    event_types = [event.event_type for event in events]
    assert RunEventType.MUTATION_STARTED in event_types
    assert RunEventType.MUTATION_READBACK in event_types
    assert RunEventType.MUTATION_CLEANED in event_types
    approvals = [
        event for event in events
        if event.event_type is RunEventType.APPROVAL_DECIDED
    ]
    assert len(approvals) == 2
    assert {event.payload["source"] for event in approvals} == {"platform_policy"}
    store.close()


def test_live_policy_projection_child_inheritance_and_stable_prefix() -> None:
    policy = _policy(
        policy_id="policy-context",
        notes="token=should-not-leak operator note for app.example.test",
    )
    parent = _live_task(policy).model_copy(
        update={"agent_instance_id": "live-parent-root"}
    )
    harness = default_runtime_v3_harness_registry()
    resolved = RuntimeV3AgentInstanceResolver(harness).resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Verify one delegated sub-question.",
        ),
        run_id="live-parent",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=8),
    )
    assert resolved.task.live_context_policy == policy
    assert resolved.spec.target_context is TargetContext.LIVE

    builder = RuntimeV3ContextBuilder()
    first = builder.build(
        run_id="live-parent",
        step=0,
        task=parent,
        observations=(),
        capabilities=_capabilities(),
    )
    second = builder.build(
        run_id="live-parent",
        step=1,
        task=parent,
        observations=(),
        capabilities=_capabilities(),
    )
    assert first.live_context == model_visible_live_context(parent)
    assert first.live_context is not None
    serialized = first.live_context.model_dump(mode="json")
    assert "policy_id" not in serialized
    assert "engagement_id" not in serialized
    assert "policy_id" not in first.model_dump_json()
    assert "engagement_id" not in first.model_dump_json()
    assert "should-not-leak" not in serialized["notes"]
    assert first.stable_prefix_sha256 == second.stable_prefix_sha256

    changed = parent.model_copy(
        update={
            "live_context_policy": policy.model_copy(
                update={"mutation_mode": LiveMutationMode.AUTHORIZED}
            )
        }
    )
    changed_context = builder.build(
        run_id="live-parent",
        step=0,
        task=changed,
        observations=(),
        capabilities=_capabilities(),
    )
    assert changed_context.stable_prefix_sha256 != first.stable_prefix_sha256


