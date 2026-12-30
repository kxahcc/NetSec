from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_runtime_v3_cli.headless_target_lifecycle import (  # noqa: E402
    verified_ephemeral_target_disposal,
    verified_external_target_disposal,
)
from netsec_runtime_v3_cli.headless_resume import (  # noqa: E402
    latest_ephemeral_target_handle,
    target_generation,
    target_generation_floor,
)
from agent.kernel.resume_guidance import ResumeGuidanceMixin  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    TargetLifecycleMode,
    TaskSpec,
)


def _ephemeral_task(generation: int = 2) -> TaskSpec:
    return TaskSpec(
        task_id="task-ephemeral-resume",
        objective="Recover the isolated target safely.",
        task_type="benchmark",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        metadata={
            "target_lifecycle_handle": {
                "schema_version": "netsec.runtime_v3_target_handle/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": "run-ephemeral-resume",
                "adapter_id": "fixture",
                "container_name": "fixture-container",
                "network_name": "fixture-network",
                "spec_sha256": "abc",
                "generation": generation,
            }
        },
    )


def _event(event_type: RunEventType, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(event_type=event_type, payload=payload)


def test_headless_resume_requires_latest_verified_disposal_for_same_generation() -> None:
    task = _ephemeral_task(generation=2)
    events = (
        _event(
            RunEventType.TARGET_PROVISIONED,
            {"handle": {"generation": 2}},
        ),
        _event(
            RunEventType.TARGET_DISPOSED,
            {
                "generation": 2,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
            },
        ),
    )

    assert verified_ephemeral_target_disposal(task, events) is True
    assert verified_ephemeral_target_disposal(
        task,
        events
        + (
            _event(
                RunEventType.TARGET_PROVISIONED,
                {"handle": {"generation": 3}},
            ),
        ),
    ) is False
    assert verified_ephemeral_target_disposal(
        task,
        (
            _event(
                RunEventType.TARGET_DISPOSED,
                {"generation": 2, "cleanup_verified": False},
            ),
        ),
    ) is False


def test_headless_resume_requires_latest_external_disposal_generation() -> None:
    provisioned = _event(
        RunEventType.TARGET_PROVISIONED,
        {"handle": {"generation": 2}},
    )
    disposed = _event(
        RunEventType.TARGET_DISPOSED,
        {
            "lifecycle": "external_managed",
            "generation": 2,
            "cleanup_verified": True,
            "endpoints_invalidated": True,
        },
    )

    assert verified_external_target_disposal((provisioned, disposed)) is True
    assert verified_external_target_disposal((disposed,)) is False
    assert verified_external_target_disposal(
        (
            provisioned,
            _event(
                RunEventType.TARGET_DISPOSED,
                {
                    "lifecycle": "external_managed",
                    "generation": 1,
                    "cleanup_verified": True,
                    "endpoints_invalidated": True,
                },
            ),
        )
    ) is False
    assert verified_external_target_disposal(
        (
            provisioned,
            _event(
                RunEventType.TARGET_DISPOSED,
                {
                    "lifecycle": "external_managed",
                    "generation": 2,
                    "cleanup_verified": False,
                    "endpoints_invalidated": False,
                },
            ),
        )
    ) is False


def test_headless_resume_recovers_monotonic_target_generation_floor() -> None:
    events = (
        _event(
            RunEventType.TARGET_PROVISIONED,
            {"handle": {"generation": 2}},
        ),
        _event(
            RunEventType.TARGET_DISPOSED,
            {"generation": 2, "cleanup_verified": True},
        ),
        _event(
            RunEventType.TARGET_PROVISIONED,
            {"handle": {"generation": 3}},
        ),
    )
    assert target_generation_floor(events) == 3


def test_headless_resume_recovers_latest_ephemeral_handle_after_in_run_reset() -> None:
    events = (
        _event(
            RunEventType.TARGET_PROVISIONED,
            {
                "handle": {
                    "lifecycle": "ephemeral",
                    "generation": 1,
                    "target": "http://172.30.0.5:8080",
                }
            },
        ),
        _event(
            RunEventType.TARGET_DISPOSED,
            {"generation": 1, "cleanup_verified": True},
        ),
        _event(
            RunEventType.TARGET_PROVISIONED,
            {
                "handle": {
                    "lifecycle": "ephemeral",
                    "generation": 2,
                    "target": "http://172.30.0.5:8080",
                }
            },
        ),
    )
    handle = latest_ephemeral_target_handle(events)
    assert handle is not None
    assert handle["generation"] == 2
    assert latest_ephemeral_target_handle(
        events + (_event(RunEventType.TARGET_DISPOSED, {"generation": 2}),)
    ) is None


def test_target_generation_reads_and_bounds_the_persisted_handle() -> None:
    assert target_generation(_ephemeral_task(2)) == 2
    missing = TaskSpec(
        task_id="task-no-handle",
        objective="Recover without a persisted handle.",
        task_type="benchmark",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
    )
    assert target_generation(missing) == 1
    invalid = _ephemeral_task(2).model_copy(
        update={
            "metadata": {
                "target_lifecycle_handle": {"generation": "not-a-number"}
            }
        }
    )
    assert target_generation(invalid) == 1


def test_kernel_resume_does_not_duplicate_headless_run_resumed_event() -> None:
    class Recorder(ResumeGuidanceMixin):
        def __init__(self) -> None:
            self.appended: list[RunEventType] = []

        def _append_event(self, _run_id: str, event_type: RunEventType, payload: dict):
            self.appended.append(event_type)
            return SimpleNamespace(payload=payload)

    finished = SimpleNamespace(
        event_type=RunEventType.RUN_FINISHED,
        sequence=1,
        payload={"status": "partial", "reason": "budget_exhausted"},
    )
    resumed = SimpleNamespace(
        event_type=RunEventType.RUN_RESUMED,
        sequence=2,
        payload={"budget_extension": {"effective": {"max_cost_usd": 0.2}}},
    )
    provisioned = SimpleNamespace(
        event_type=RunEventType.TARGET_PROVISIONED,
        sequence=3,
        payload={"generation": 2},
    )
    recorder = Recorder()
    recorder._record_resume_state(
        "run-ephemeral-resume",
        task=_ephemeral_task(2),
        existing=(finished, resumed, provisioned),
        latest_state_event=resumed,
        started=True,
    )

    assert recorder.appended == []
    assert recorder._resume_guidance_for("run-ephemeral-resume")
