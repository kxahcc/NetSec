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
    for forbidden in ("obligation_id", "coverage_debt", "settlement", "hypothesis_id"):
        assert forbidden not in panel.casefold()


def test_compatibility_facade_is_v3_projected_and_read_only() -> None:
    route = (
        ROOT / "services" / "api" / "netsec_control_plane" / "route_runtime_v3.py"
    ).read_text(encoding="utf-8")

    assert "netsec.runtime_v3_compat/1" in route
    assert "RuntimeV3ViewModelProjector" in route
    assert "@router.post" not in route
    assert "@router.put" not in route
    assert "@router.delete" not in route
