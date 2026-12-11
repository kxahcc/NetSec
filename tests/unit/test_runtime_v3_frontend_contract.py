from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "apps" / "web" / "src"


def test_task_center_and_cockpit_use_the_stable_v3_panel() -> None:
    panel = (WEB / "components" / "runtime-v3-run-panel.tsx").read_text(encoding="utf-8")
    task_center = (WEB / "features" / "tasks" / "TaskCenterPage.tsx").read_text(
        encoding="utf-8"
    )
    cockpit = (WEB / "features" / "cockpit" / "AgentCockpitPage.tsx").read_text(
        encoding="utf-8"
    )

    assert "RuntimeV3RunPanel" in task_center
    assert "RuntimeV3RunPanel" in cockpit
    assert "runtime_v3_run_id" in panel
    assert "pauseRuntimeV3Run" in panel
    assert "resumeRuntimeV3Run" in panel
    assert "cancelRuntimeV3Run" in panel
    assert "decideRuntimeV3Approval" in panel
    assert "view.approvals" in panel
    assert "view.evaluator_feedback" in panel
    assert "view.findings" in panel
    assert "view.verdicts" in panel
    assert '["planned", "running", "paused"]' in panel
    types = (WEB / "types" / "runtime-v3.ts").read_text(encoding="utf-8")
    assert "approvals: RuntimeV3Approval[]" in types
    assert "evaluator_feedback: RuntimeV3EvaluatorFeedback[]" in types
    for forbidden in ("obligation_id", "coverage_debt", "settlement", "hypothesis_id"):
        assert forbidden not in panel.casefold()


def test_host_workspace_starts_and_renders_runtime_v3_without_legacy_debt_ui() -> None:
    host_page = (WEB / "features" / "host" / "HostPage.tsx").read_text(encoding="utf-8")
    host_actions = (WEB / "app" / "useAssetHostActions.ts").read_text(encoding="utf-8")

    assert "RuntimeV3RunPanel" in host_page
    assert "runtimeV3RunId" in host_page
    assert "startRuntimeV3EngagementRun" in host_actions
    assert "createAgentRuntimeTask" not in host_actions
    assert "prepare_host_runs" not in host_actions
    assert "launched.task_id" in host_actions


def test_compatibility_facade_is_v3_projected_and_immutable() -> None:
    route = (
        ROOT / "services" / "api" / "netsec_control_plane" / "route_runtime_v3.py"
    ).read_text(encoding="utf-8")

    assert "netsec.runtime_v3_compat/1" in route
    assert "RuntimeV3ViewModelProjector" in route
    # Phase 8 promotes V3 to the only new-run authority. Mutation endpoints may
    # start/approve V3 work, but the V2 compatibility facade remains projection-only.
    assert '@router.post("/runs"' in route
    assert '@router.post("/runs/{run_id}/approvals/{approval_id}"' in route
    assert '@router.post("/compat' not in route
    assert "@router.put" not in route
    assert "@router.delete" not in route
