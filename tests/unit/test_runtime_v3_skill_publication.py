from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import app as control_app  # noqa: E402
from netsec_control_plane.missions import ActionRequestDecisionRequest  # noqa: E402
from netsec_v2_contracts import ContractViolation  # noqa: E402


class _DraftStore:
    def __init__(self) -> None:
        self.approved: list[tuple[str, str]] = []
        self.rejected: list[tuple[str, str]] = []

    def approve_draft(self, skill_name: str, *, actor_id: str, notes: str, qualification):
        self.approved.append((skill_name, notes))
        return SimpleNamespace(name=skill_name, version="1.0.0"), Path("/skills/approved") / skill_name

    def reject_draft(self, skill_name: str, *, actor_id: str, notes: str):
        self.rejected.append((skill_name, notes))
        return SimpleNamespace(name=skill_name, version="1.0.0"), Path("/skills/rejected") / skill_name


class _Registry:
    def __init__(self) -> None:
        self.enabled: list[tuple[str, bool]] = []

    def set_enabled(self, skill_name: str, enabled: bool) -> None:
        self.enabled.append((skill_name, enabled))


def _event(name: str) -> SimpleNamespace:
    return SimpleNamespace(model_dump=lambda mode="json": {"event_type": name})


def _runtime() -> SimpleNamespace:
    return SimpleNamespace(
        active_store=object(),
        active_skill_draft_store=_DraftStore(),
        active_skill_registry=_Registry(),
    )


def _selected(*, graph_kind: str = "skill_publication") -> SimpleNamespace:
    return SimpleNamespace(
        action_request_id="ar-skill-1",
        gate_type="skill_publication",
        resume_payload={"graph_kind": graph_kind, "skill_name": "verified-web"},
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-1",
        host_run_id=None,
        execution_attempts=0,
    )


def _install_context(monkeypatch, selected: SimpleNamespace, runtime: SimpleNamespace) -> list[str]:
    emitted: list[str] = []

    def emit(_store, _engagement_id, *, event_type: str, **_: object):
        emitted.append(event_type)
        return _event(event_type)

    updated = SimpleNamespace(
        action_request_id=selected.action_request_id,
        model_dump=lambda mode="json": {"action_request_id": selected.action_request_id},
    )
    monkeypatch.setattr(
        control_app,
        "_load_action_request_decision_context",
        lambda *_args, **_kwargs: (
            selected,
            "eng-1",
            object(),
            "",
            "",
            "",
            selected.resume_payload["graph_kind"],
        ),
    )
    monkeypatch.setattr(
        control_app,
        "_append_action_request_decision_events",
        lambda *_args, **_kwargs: (_event("action_request.decided"), _event("action_request.execution_started")),
    )
    monkeypatch.setattr(control_app, "emit_control_plane_event", emit)
    monkeypatch.setattr(control_app, "_engagement_skill_qualification", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(
        control_app,
        "current_mission_projection",
        lambda *_args, **_kwargs: SimpleNamespace(action_requests=(updated,)),
    )
    return emitted


def test_skill_publication_approval_never_resumes_a_legacy_graph(monkeypatch) -> None:
    runtime = _runtime()
    selected = _selected()
    emitted = _install_context(monkeypatch, selected, runtime)

    result = control_app._decide_skill_publication_request(
        selected.action_request_id,
        ActionRequestDecisionRequest(decision="approve", actor_id="operator", reason="Reviewed"),
        runtime=runtime,
    )

    assert result["graph_resumed"] is True
    assert result["graph_run"] is None
    assert result["host_graph_run"] is None
    assert runtime.active_skill_draft_store.approved == [("verified-web", "Reviewed")]
    assert runtime.active_skill_registry.enabled == [("verified-web", True)]
    assert emitted == ["skill.approved", "action_request.completed"]


def test_skill_publication_rejection_is_audited_without_graph_resume(monkeypatch) -> None:
    runtime = _runtime()
    selected = _selected()
    emitted = _install_context(monkeypatch, selected, runtime)

    result = control_app._decide_skill_publication_request(
        selected.action_request_id,
        ActionRequestDecisionRequest(decision="reject", actor_id="operator", reason="Not general enough"),
        runtime=runtime,
    )

    assert result["graph_resumed"] is False
    assert runtime.active_skill_draft_store.rejected == [("verified-web", "Not general enough")]
    assert runtime.active_skill_registry.enabled == []
    assert emitted == ["skill.rejected", "action_request.completed"]


def test_skill_endpoint_rejects_a_non_publication_action_request(monkeypatch) -> None:
    runtime = _runtime()
    selected = _selected(graph_kind="agent_tool")
    _install_context(monkeypatch, selected, runtime)

    with pytest.raises(ContractViolation, match="non-publication"):
        control_app._decide_skill_publication_request(
            selected.action_request_id,
            ActionRequestDecisionRequest(decision="approve", actor_id="operator"),
            runtime=runtime,
        )
