from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane import route_engagements_agent_graph as routes


class _Store:
    def __init__(self) -> None:
        self.count = 3
        self.event_reads = 0

    def count_events(self, _engagement_id: str) -> int:
        return self.count

    def list_events(self, _engagement_id: str) -> tuple[object, ...]:
        self.event_reads += 1
        return (object(),)


def test_agent_graph_web_projection_is_cached_until_the_ledger_changes(monkeypatch) -> None:
    routes._AGENT_GRAPH_SNAPSHOT_CACHE.clear()
    builds: list[int] = []
    sentinel = SimpleNamespace(agents=())

    def build(*, engagement_id: str, events: tuple[object, ...]) -> object:
        builds.append(len(events))
        return sentinel

    monkeypatch.setattr(routes, "build_agent_graph_snapshot", build)
    store = _Store()

    assert routes._agent_graph_snapshot_for_web(store, "eng") is sentinel
    assert routes._agent_graph_snapshot_for_web(store, "eng") is sentinel
    assert store.event_reads == 1
    assert builds == [1]

    store.count = 4
    assert routes._agent_graph_snapshot_for_web(store, "eng") is sentinel
    assert store.event_reads == 2
    assert builds == [1, 1]
