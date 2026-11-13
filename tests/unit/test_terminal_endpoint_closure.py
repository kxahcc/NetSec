from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane import route_engagements_hosts  # noqa: E402


class _Store:
    def __init__(self) -> None:
        self.saved: dict | None = None

    def save_host_target_state(self, engagement_id: str, run_id: str, state: dict) -> None:
        assert engagement_id == "eng-terminal-closure"
        assert run_id == "host-terminal-closure"
        self.saved = state


def test_terminal_endpoint_sweep_is_reflected_as_visited_not_as_reviewed(monkeypatch) -> None:
    probed = "http://target.test/vulnerabilities/stored-xss"
    monkeypatch.setattr(
        route_engagements_hosts,
        "run_endpoint_coverage_closure",
        lambda **_kwargs: {
            "probed_endpoint_count": 1,
            "probed_targets": [probed],
        },
    )
    state = HostTargetLoopState(
        engagement_id="eng-terminal-closure",
        host_run_id="host-terminal-closure",
        target="http://target.test/",
        visited_endpoints=["http://target.test/"],
    )
    store = _Store()

    route_engagements_hosts._close_terminal_host_endpoint_coverage(
        store,
        engagement_id="eng-terminal-closure",
        run_id="host-terminal-closure",
        state=state,
    )

    assert probed in state.visited_endpoints
    assert state.surface_review_records == []
    assert store.saved is not None
    assert probed in store.saved["visited_endpoints"]


def test_terminal_probe_requires_a_refreshed_report_snapshot() -> None:
    assert route_engagements_hosts._terminal_snapshot_requires_refresh(
        {"probed_endpoint_count": 2}
    )
    assert not route_engagements_hosts._terminal_snapshot_requires_refresh(
        {"probed_endpoint_count": 0}
    )
