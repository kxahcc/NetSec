"""High-risk gate reads the whole event stream (self-audit A-6).

A recent-events window would drop an accepted claim recorded early in a long
run and ask the operator for a gate the ledger had already satisfied.
"""

from __future__ import annotations

from netsec_control_plane.app import _ledger_has_accepted_deep_claim


class _Store:
    def __init__(self, events: list[dict], *, raise_on_full: bool = False) -> None:
        self._events = events
        self._raise_on_full = raise_on_full
        self.full_calls = 0
        self.recent_calls = 0

    def list_events(self, engagement_id: str):  # noqa: ANN001, ANN201
        self.full_calls += 1
        if self._raise_on_full:
            raise RuntimeError("full listing unavailable")
        return self._events

    def list_recent_events(self, engagement_id: str, limit: int = 100):  # noqa: ANN001, ANN201
        self.recent_calls += 1
        return self._events[-limit:]


class _Runtime:
    def __init__(self, store: _Store) -> None:
        self.active_store = store


def _accepted_deep_event() -> dict:
    return {
        "event_id": "e1",
        "engagement_id": "eng-test",
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "payload": {
            "task_id": "t1",
            "metadata": {},
            "evidence_judgements": [
                {
                    "claim": "unique marker read back",
                    "target": "http://target.test",
                    "evidence_ref": "ev_a",
                    "status": "confirmed",
                    "evidence_shape": "readback",
                    "category": "command_injection",
                }
            ],
        },
    }


def _accepted_deep_observation_event() -> dict:
    return {
        "event_id": "e2",
        "engagement_id": "eng-test",
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "payload": {
            "task_id": "t1",
            "metadata": {},
            "evidence_judgements": [
                {
                    "claim": "login page is reachable",
                    "target": "http://target.test/login",
                    "evidence_ref": "ev_obs",
                    "status": "confirmed",
                    "evidence_shape": "unauthenticated_reachable",
                    "category": "technology",
                    "claim_kind": "observation",
                }
            ],
        },
    }


def _raw_progress_resurrects_downgraded_verdict() -> list[dict]:
    turn = _accepted_deep_event()
    turn["payload"]["evidence_judgements"][0]["status"] = "needs_evidence"
    turn["payload"]["evidence_judgements"][0]["missing"] = ["target_bound_ref"]
    progress = {
        "event_id": "e3",
        "engagement_id": "eng-test",
        "event_type": "agent_runtime.host_stage_tool_loop_progress",
        "payload": turn["payload"],
    }
    return [turn, progress]


def test_whole_stream_is_preferred() -> None:
    store = _Store([_accepted_deep_event()])
    assert _ledger_has_accepted_deep_claim("eng-test", runtime=_Runtime(store)) is True
    assert store.full_calls == 1
    assert store.recent_calls == 0


def test_bounded_window_is_a_fallback() -> None:
    store = _Store([_accepted_deep_event()], raise_on_full=True)
    assert _ledger_has_accepted_deep_claim("eng-test", runtime=_Runtime(store)) is True
    assert store.recent_calls == 1


def test_no_accepted_deep_claim_is_false() -> None:
    events = [{"event_id": "e1", "event_type": "agent_runtime.tool_loop_turn_recorded", "payload": {}}]
    assert _ledger_has_accepted_deep_claim("eng-test", runtime=_Runtime(_Store(events))) is False


def test_an_observation_does_not_satisfy_the_deep_claim_gate() -> None:
    store = _Store([_accepted_deep_observation_event()])
    assert _ledger_has_accepted_deep_claim("eng-test", runtime=_Runtime(store)) is False


def test_a_progress_projection_cannot_resurrect_a_downgraded_verdict() -> None:
    store = _Store(_raw_progress_resurrects_downgraded_verdict())
    assert _ledger_has_accepted_deep_claim("eng-test", runtime=_Runtime(store)) is False
