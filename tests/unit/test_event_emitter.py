from __future__ import annotations

from typing import Any

import pytest

from netsec_v2_contracts import ContractViolation
from netsec_control_plane.event_emitter import emit_control_plane_event


class RecordingStore:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def append_event(self, engagement_id: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append({"engagement_id": engagement_id, **kwargs})
        return {"event_id": "evt-recorded"}


class StrictOptionalStore:
    def append_event(
        self,
        engagement_id: str,
        *,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
    ) -> dict[str, str]:
        return {"engagement_id": engagement_id, "event_type": event_type}


def test_event_emitter_writes_through_the_store_contract() -> None:
    store = RecordingStore()

    event = emit_control_plane_event(
        store,
        "eng-emitter",
        event_type="agent_framework.graph_run",
        actor="agent_framework",
        payload={"schema_version": "netsec.test/1"},
        run_id="run-1",
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-run-1",
    )

    assert event == {"event_id": "evt-recorded"}
    assert store.calls == [
        {
            "engagement_id": "eng-emitter",
            "event_type": "agent_framework.graph_run",
            "actor": "agent_framework",
            "payload": {"schema_version": "netsec.test/1"},
            "run_id": "run-1",
            "mission_id": "mission-1",
            "conversation_id": "conversation-1",
            "graph_run_id": "graph-run-1",
        }
    ]


def test_event_emitter_omits_empty_evidence_refs_for_store_compatibility() -> None:
    event = emit_control_plane_event(
        StrictOptionalStore(),
        "eng-emitter",
        event_type="agent_runtime.task_created",
        actor="agent_runtime",
        payload={},
    )

    assert event == {
        "engagement_id": "eng-emitter",
        "event_type": "agent_runtime.task_created",
    }


@pytest.mark.parametrize(
    ("event_type", "actor", "payload"),
    [
        ("totally_unknown_event", "actor", {}),
        ("agent_framework.graph_run", "", {}),
        ("agent_framework.graph_run", "actor", None),
    ],
)
def test_event_emitter_rejects_invalid_contracts_before_persistence(
    event_type: str,
    actor: str,
    payload: Any,
) -> None:
    store = RecordingStore()

    with pytest.raises(ContractViolation):
        emit_control_plane_event(
            store,
            "eng-emitter",
            event_type=event_type,
            actor=actor,
            payload=payload,
        )

    assert store.calls == []
