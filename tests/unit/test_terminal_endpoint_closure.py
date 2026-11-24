from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import route_engagements_hosts  # noqa: E402


def test_terminal_host_completion_has_no_platform_endpoint_sweep() -> None:
    assert not hasattr(route_engagements_hosts, "_close_terminal_host_endpoint_coverage")
    assert not hasattr(route_engagements_hosts, "_terminal_snapshot_requires_refresh")
    assert not hasattr(route_engagements_hosts, "run_endpoint_coverage_closure")
