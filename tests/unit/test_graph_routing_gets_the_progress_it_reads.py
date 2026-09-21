"""The router's reading has to land where the router looks.

``obligation_graph_spec`` routes on ``state.metadata["obligation_summary"]``
(``obligation_total`` / ``open_obligation_count``).  The per-pass refresher returns exactly
that summary, but ``_apply_progress_refresh`` wrote its keys loose at the top of the patch, so
the one key the router reads was never refreshed by it.  Measured on the live run
(2026-09-21): the platform's ledger held 77 obligations while the graph looped
``decide -> enumerate`` 25 times -- "the router is fed a stale reading and sends the same batch
back forever", which is precisely what that function's own docstring says it prevents.

Pins:

1. the refresher's reading lands in ``metadata["obligation_summary"]``;
2. the routing conditions can then decide (open work routes to prove, not to enumerate);
3. the node's own metadata (e.g. the enumeration marker) survives the merge.
"""

from __future__ import annotations

from netsec_agent_framework.obligation_graph_spec import OBLIGATION_CONDITIONS
from netsec_agent_framework.service_handlers import _apply_progress_refresh


def _refresh(patch: dict, reading: dict) -> dict:
    return _apply_progress_refresh(patch, state={}, progress_refresher=lambda _state: reading)


def test_the_reading_lands_where_the_router_reads_it() -> None:
    patch = _refresh({}, {"obligation_total": 77, "open_obligation_count": 11})

    assert patch["metadata"]["obligation_summary"] == {
        "obligation_total": 77,
        "open_obligation_count": 11,
    }
    assert "obligation_total" not in patch, "the reading was left loose at the top of the patch"


def test_the_router_can_then_decide() -> None:
    patch = _refresh({}, {"obligation_total": 77, "open_obligation_count": 11})

    assert OBLIGATION_CONDITIONS["obligations_remain_open"](patch) is True
    assert OBLIGATION_CONDITIONS["all_obligations_terminal"](patch) is False
    assert OBLIGATION_CONDITIONS["obligations_empty_needs_enumeration"](patch) is False


def test_an_empty_ledger_after_enumeration_is_terminal_not_a_reason_to_loop() -> None:
    patch = _refresh(
        {"metadata": {"obligation_enumeration": {"recorded": True}}},
        {"obligation_total": 0, "open_obligation_count": 0},
    )

    assert OBLIGATION_CONDITIONS["obligations_empty_needs_enumeration"](patch) is False
    assert OBLIGATION_CONDITIONS["all_obligations_terminal"](patch) is True
    assert patch["metadata"]["obligation_enumeration"] == {"recorded": True}, (
        "the node's own marker was dropped by the merge"
    )


def test_a_failed_refresh_is_still_recorded_as_a_blocker() -> None:
    def _boom(_state):
        raise RuntimeError("ledger unreadable")

    patch = _apply_progress_refresh({}, state={}, progress_refresher=_boom)

    assert any(
        str(blocker).startswith("obligation_progress_unavailable:")
        for blocker in patch["blockers"]
    )
