from __future__ import annotations

from netsec_agent_framework.execution_core import LangGraphExecutionCoreRegistry


class _FakeGraph:
    def invoke(self, state, *, config):  # noqa: ANN001 - fake LangGraph surface
        return state


def test_inactive_execution_cores_are_bounded_while_active_ownership_survives() -> None:
    registry = LangGraphExecutionCoreRegistry(max_cores=2)
    active = registry.bind(_FakeGraph(), run_id="active")
    active._active = True  # model an in-flight graph ownership without invoking it

    registry.bind(_FakeGraph(), run_id="old-1")
    registry.bind(_FakeGraph(), run_id="old-2")
    registry.bind(_FakeGraph(), run_id="newest")

    assert registry.status("active") is not None
    assert registry.status("newest") is not None
    assert len(registry._cores) <= 2
