"""P4: a slow list projection must say which stage was slow."""

from __future__ import annotations

import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    LIST_PROJECTION_SLOW_SECONDS,
    time_list_projection,
)


def test_slow_projection_logs_the_stage(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="netsec.control_plane.slow"):
        elapsed = time_list_projection(
            "engagements",
            time.monotonic() - (LIST_PROJECTION_SLOW_SECONDS + 0.5),
            detail="engagements=9",
        )
    assert elapsed >= LIST_PROJECTION_SLOW_SECONDS
    assert any(
        "slow list projection stage=engagements" in record.getMessage()
        and "engagements=9" in record.getMessage()
        for record in caplog.records
    )


def test_fast_projection_stays_quiet(caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="netsec.control_plane.slow"):
        elapsed = time_list_projection("missions", time.monotonic())
    assert elapsed < LIST_PROJECTION_SLOW_SECONDS
    assert caplog.records == []


def test_all_three_list_routes_are_instrumented() -> None:
    """Mechanical guard: /engagements, /missions and /agent-conversations all
    report their projection stage, so a future route cannot reintroduce an
    unattributed multi-second poll."""

    source_root = ROOT / "services" / "api" / "netsec_control_plane"
    expected = {
        "route_engagements_misc.py": "engagements",
        "route_missions.py": "missions",
        "route_agent_conversations.py": "agent_conversations",
    }
    for filename, stage in expected.items():
        source = (source_root / filename).read_text(encoding="utf-8")
        assert "time_list_projection(" in source, filename
        assert f'"{stage}"' in source, (filename, stage)
