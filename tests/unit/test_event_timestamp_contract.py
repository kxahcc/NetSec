from __future__ import annotations

import ast
import sys
from datetime import timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages/contracts"))
sys.path.insert(0, str(ROOT / "services/control_plane"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import AgentEvent  # noqa: E402


def test_agent_events_default_to_timezone_aware_utc() -> None:
    event = AgentEvent(
        event_id="evt-time-1",
        engagement_id="eng-time-1",
        event_type="api_contract.probe",
        actor="test",
    )

    assert event.created_at.tzinfo is not None
    assert event.created_at.utcoffset() == timezone.utc.utcoffset(None)


def test_event_store_round_trip_preserves_utc_timestamp() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-time-1",
            root_domains=("example.test",),
        )
    )
    event = store.append_event(
        "eng-time-1",
        event_type="api_contract.probe",
        actor="test",
        payload={},
    )

    restored = store.list_events("eng-time-1")[-1]

    assert restored.created_at.tzinfo is not None
    assert restored.created_at.utcoffset() == timezone.utc.utcoffset(None)
    assert restored.created_at == event.created_at


def test_control_plane_source_does_not_create_naive_timestamps() -> None:
    """Naive timestamps are serialized as local time and break event ordering.

    This is a source contract, not a historical-data repair: existing bad rows
    stay immutable, but new control-plane code may not introduce
    ``datetime.now()`` or ``datetime.utcnow()``.
    """

    violations: list[str] = []
    root = ROOT / "services/control_plane/netsec_control_plane"
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call = ast.unparse(node.func)
            if call == "datetime.utcnow" or (call == "datetime.now" and not node.args):
                violations.append(f"{path.relative_to(ROOT)}:{node.lineno}: {call}")

    assert not violations, "\n".join(violations)
