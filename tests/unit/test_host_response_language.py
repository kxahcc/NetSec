from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import _host_stage_response_language  # noqa: E402


class _Store:
    def list_events_by_types(self, engagement_id: str, event_types):
        assert engagement_id == "eng-language"
        assert event_types == ("engagement.created",)
        return (
            SimpleNamespace(
                event_type="engagement.created",
                payload={"response_language": "zh-CN"},
            ),
        )


def test_host_stage_language_follows_the_engagement_not_the_default() -> None:
    assert (
        _host_stage_response_language(
            "eng-language",
            active_store=_Store(),
        )
        == "zh-CN"
    )
