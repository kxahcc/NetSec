from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import app_helpers
from netsec_v2_contracts import AgentEvent  # noqa: E402


def _event(event_id: str, payload: dict[str, object] | None = None) -> AgentEvent:
    return AgentEvent(
        event_id=event_id,
        engagement_id="eng",
        event_type="agent_runtime.model_call_completed",
        actor="test",
        payload=payload or {},
        created_at=datetime.now(timezone.utc),
    )


def test_conversation_tail_scans_backwards_and_stops_at_limit(monkeypatch) -> None:
    events = tuple(_event(f"event-{index}") for index in range(100))
    summaries: list[str] = []

    def counted_summary(event: AgentEvent) -> str:
        summaries.append(event.event_id)
        return "summary"

    monkeypatch.setattr(app_helpers, "_operator_event_summary", counted_summary)
    tail = app_helpers._operator_conversation_tail(events, limit=3)

    assert [turn.turn_id for turn in tail] == ["event-97", "event-98", "event-99"]
    assert summaries == ["event-99", "event-98", "event-97"]


def test_unknown_event_summary_is_bounded_without_full_json_encoding() -> None:
    event = _event(
        "event-large",
        {"blob": "x" * 500_000, "nested": {"blob": "y" * 500_000}},
    )

    summary = app_helpers._operator_event_summary(event)

    assert summary.startswith("agent_runtime.model_call_completed:")
    assert len(summary) <= 260
