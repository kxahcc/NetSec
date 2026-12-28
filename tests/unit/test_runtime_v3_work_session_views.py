from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import runtime_v3_work_session_views as views  # noqa: E402
from netsec_control_plane.runtime_v3_work_session_models import (  # noqa: E402
    WorkSessionKind,
    WorkSessionRecord,
)


def test_work_session_hydration_batches_project_run_scans(monkeypatch) -> None:
    sessions = tuple(
        WorkSessionRecord(
            work_session_id=session_id,
            project_id=project_id,
            kind=WorkSessionKind.AGENT_CHAT,
            title=session_id,
            current_version=1,
        )
        for session_id, project_id in (
            ("s1", "project-a"),
            ("s2", "project-b"),
            ("s3", "project-a"),
        )
    )
    calls: list[tuple[str, ...]] = []

    def batch(project_ids, *, runtime_store, product_store):
        del runtime_store, product_store
        calls.append(tuple(project_ids))
        return {}

    monkeypatch.setattr(views, "build_run_briefs_by_project", batch)
    hydrated = views.hydrate_work_sessions(
        sessions,
        runtime_store=object(),
        product_store=object(),
    )

    assert calls == [("project-a", "project-b")]
    assert [item.work_session_id for item in hydrated] == ["s1", "s2", "s3"]
