from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app import (  # noqa: E402
    _host_target_response_language,
    _resolve_engagement_report_language,
)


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
        _host_target_response_language(
            "eng-language",
            active_store=_Store(),
        )
        == "zh-CN"
    )


def test_report_language_follows_operator_intake_for_every_artifact() -> None:
    class _IntakeStore:
        def list_events_by_types(self, engagement_id: str, event_types):
            assert engagement_id == "eng-language"
            assert event_types == (
                "engagement.created",
                "operator_intake.committed",
            )
            return (
                SimpleNamespace(
                    event_type="engagement.created",
                    payload={"response_language": "zh-CN"},
                ),
                SimpleNamespace(
                    event_type="operator_intake.committed",
                    payload={
                        "plan": {
                            "runtime_config": {
                                "response_language": "en-US",
                            }
                        }
                    },
                ),
            )

    language = _resolve_engagement_report_language(
        "eng-language",
        runtime=SimpleNamespace(
            active_store=_IntakeStore(),
        ),
        fallback="zh-CN",
    )

    assert language == "en-US"
