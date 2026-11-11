from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_host_target_loop_is_cleared_before_recovery_requests() -> None:
    source = (
        ROOT / "apps/web/src/app/useHostRecoveryActions.ts"
    ).read_text(encoding="utf-8")

    clear = source.index("setHostTargetLoopState(null);")
    request = source.index("const [payload, targetLoopPayload] = await Promise.all")
    assert clear < request
    assert "must not leave the previous snapshot" in source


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
