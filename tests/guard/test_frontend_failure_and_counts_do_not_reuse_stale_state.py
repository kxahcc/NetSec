from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_deleted_host_target_loop_state_is_not_requested_by_the_frontend() -> None:
    source = (
        ROOT / "apps/web/src/app/useHostRecoveryActions.ts"
    ).read_text(encoding="utf-8")

    assert "api.hostTargetLoopState" not in source
    assert "targetLoopPayload" not in source
    assert "requestJson" not in source
    assert "async () => undefined" in source
    for retired_action in (
        "loadHostRunRecovery",
        "loadHostEvidenceSyncDetail",
        "syncHostRunEvidence",
        "prepareResumeHostRun",
    ):
        assert retired_action in source


def test_task_evidence_count_prefers_canonical_zero_instead_of_falling_through() -> None:
    source = (
        ROOT / "apps/web/src/features/cockpit/CurrentTaskCard.tsx"
    ).read_text(encoding="utf-8")

    assert "targetSession.evidence_count ?? targetSession.evidence.length" in source
    assert "targetSession?.evidence_count ||" not in source

    task_center = ROOT / "apps/web/src/features/tasks/TaskCenterPage.tsx"
    task_center_source = task_center.read_text(encoding="utf-8")
    assert "RuntimeV3RunsPanel" in task_center_source
    assert "missionTargetSession" not in task_center_source

    v3_runs = (
        ROOT / "apps/web/src/components/runtime-v3-runs-panel.tsx"
    ).read_text(encoding="utf-8")
    assert "{run.evidence_count} evidence" in v3_runs
    assert "run.evidence_count ||" not in v3_runs
