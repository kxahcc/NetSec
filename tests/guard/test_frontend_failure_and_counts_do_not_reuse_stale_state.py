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
    project_tasks = (
        ROOT / "apps/web/src/features/project-tasks/ProjectTasksPage.tsx"
    ).read_text(encoding="utf-8")
    assert "RuntimeV3RunPanel" in project_tasks
    assert "ProductRunCard" in project_tasks
    assert "missionTargetSession" not in project_tasks

    v3_runs = (
        ROOT / "apps/web/src/components/runtime-v3-runs-panel.tsx"
    ).read_text(encoding="utf-8")
    assert (
        'L("runtimeV3.runs.evidenceCount", { count: run.evidence_count })'
        in v3_runs
    )
    assert "run.evidence_count ||" not in v3_runs
    run_card = (
        ROOT / "apps/web/src/components/product-run-card.tsx"
    ).read_text(encoding="utf-8")
    assert "{run.evidence_count} {L(\"r3.tasks.evidence\")}" in run_card
    assert "run.evidence_count ||" not in run_card
