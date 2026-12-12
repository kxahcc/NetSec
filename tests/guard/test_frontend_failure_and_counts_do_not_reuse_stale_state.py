from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_deleted_host_target_loop_state_is_not_requested_by_the_frontend() -> None:
    source = (
        ROOT / "apps/web/src/app/useHostRecoveryActions.ts"
    ).read_text(encoding="utf-8")

    assert "api.hostTargetLoopState" not in source
    assert "targetLoopPayload" not in source
    assert "setHostTargetLoopState(null);" in source


def test_task_evidence_count_prefers_canonical_zero_instead_of_falling_through() -> None:
    source = (
        ROOT / "apps/web/src/features/cockpit/CurrentTaskCard.tsx"
    ).read_text(encoding="utf-8")

    assert "targetSession.evidence_count ?? targetSession.evidence.length" in source
    assert "targetSession?.evidence_count ||" not in source

    task_center = (
        ROOT / "apps/web/src/features/tasks/TaskCenterPage.tsx"
    ).read_text(encoding="utf-8")
    assert "missionTargetSession.evidence_count ?? missionTargetSession.evidence.length" in task_center
