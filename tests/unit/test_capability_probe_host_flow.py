from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import app_helpers, route_engagements_hosts  # noqa: E402


def test_host_runtime_has_no_platform_authored_capability_probe_path() -> None:
    assert not hasattr(app_helpers, "_host_run_capability_probe_pass")
    route_source = Path(route_engagements_hosts.__file__).read_text(encoding="utf-8")
    assert "run-capability-probes" not in route_source
    assert "_host_run_capability_probe_pass(" not in route_source
