from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))

neo4j = pytest.importorskip("neo4j")

from netsec_knowledge_service.external_backends import Neo4jKnowledgeGraph  # noqa: E402


class _FakeTx:
    def __init__(self) -> None:
        self.queries: list[tuple[str, dict]] = []

    def run(self, query: str, **params: object) -> list:
        self.queries.append((query, params))
        return []


class _FakeSession:
    def __init__(self) -> None:
        self.queries: list[tuple[str, dict]] = []

    def run(self, query: str, **params: object) -> list:
        self.queries.append((query, params))
        return []

    def execute_write(self, fn):
        tx = _FakeTx()
        fn(tx)
        self.queries.extend(tx.queries)

    def __enter__(self) -> "_FakeSession":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class _FakeDriver:
    def __init__(self) -> None:
        self.session_ = _FakeSession()

    def session(self, database: str | None = None) -> _FakeSession:
        return self.session_

    def close(self) -> None:
        return


def test_replace_asset_graph_runs_neo4j_cypher(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = _FakeDriver()
    monkeypatch.setattr(neo4j.GraphDatabase, "driver", lambda *args, **kwargs: driver)
    graph = Neo4jKnowledgeGraph(uri="bolt://127.0.0.1:7687", database="neo4j", username="neo4j", password="pw")

    payload = {
        "engagement_id": "eng-g-1",
        "assets": [
            {
                "asset_id": "a1",
                "asset_type": "root_domain",
                "value": "example.test",
                "status": "approved",
                "ownership_confidence": "unknown",
                "risk_flags": ["waf"],
                "web_coverage": "live",
                "attention_score": 3,
                "technologies": ["openresty"],
            },
            {
                "asset_id": "a2",
                "asset_type": "subdomain",
                "value": "app.example.test",
                "status": "approved",
                "ownership_confidence": "unknown",
                "risk_flags": [],
                "web_coverage": "live",
                "attention_score": 1,
                "technologies": ["openresty"],
            },
        ],
        "relations": [
            {
                "relation_id": "r1",
                "from_asset_id": "a2",
                "to_asset_id": "a1",
                "relation_type": "belongs_to_domain",
                "confidence": 0.95,
            }
        ],
        "services": [
            {
                "service_id": "s1",
                "host": "app.example.test",
                "port": 443,
                "service": "https",
                "scheme": "https",
                "url": "https://app.example.test",
                "status_code": 200,
                "title": "App",
                "technologies": ["openresty"],
            }
        ],
        "findings": [
            {
                "finding_id": "f1",
                "title": "SQL injection",
                "category": "sqli",
                "channel_type": "sqli",
                "url": "https://app.example.test/login?id=1",
                "param": "id",
                "method": "GET",
                "severity_signal": "high",
                "validation_tool": "sqlmap_safe_probe",
            }
        ],
        "attack_paths": [
            {
                "path_id": "p1",
                "title": "Login SQLi on app",
                "priority": "high",
                "confidence": 0.7,
                "rationale": "login param",
                "asset_ids": ["a2"],
                "finding_ids": ["f1"],
                "chain": [{"order": 1, "kind": "channel", "value": "sqli:id", "asset_id": "a2"}],
                "validation_sequence": [{"tool": "sqlmap_safe_probe", "gate": "manual_review", "command": "sqlmap -u x"}],
            }
        ],
    }

    counts = graph.replace_asset_graph(payload)
    assert counts["asset_count"] == 2
    assert counts["relation_count"] == 1
    assert counts["service_count"] == 1
    assert counts["finding_count"] == 1
    assert counts["attack_path_count"] == 1

    queries = " ".join(query for query, _ in driver.session_.queries)
    assert "NetsecAsset" in queries
    assert "ASSET_RELATION" in queries
    assert "ASSET_HOSTS_SERVICE" in queries
    assert "ASSET_HAS_FINDING" in queries
    assert "ASSET_IN_PATH" in queries
    assert "RELATES_TO" in queries
    assert "DETACH DELETE" in queries


def test_expand_asset_graph_uses_variable_length_cypher(monkeypatch: pytest.MonkeyPatch) -> None:
    driver = _FakeDriver()
    monkeypatch.setattr(neo4j.GraphDatabase, "driver", lambda *args, **kwargs: driver)
    graph = Neo4jKnowledgeGraph(uri="bolt://127.0.0.1:7687", database="neo4j", username="neo4j", password="pw")

    class _FakeRecord:
        def __getitem__(self, key: str) -> dict:
            return {"labels": ["NetsecAsset"], "properties": {"asset_id": "a1"}}

    class _FakeNode:
        def __init__(self, label: str, asset_id: str) -> None:
            self.labels = [label]
            self.element_id = asset_id

        def __getitem__(self, key: str) -> str:
            return asset_id_map[key]

    asset_id_map: dict[str, str] = {"asset_id": "a1"}

    class _FakeRel:
        def __init__(self) -> None:
            self.type = "ASSET_RELATION"
            self.start_node = _FakeNode("NetsecAsset", "a1")
            self.end_node = _FakeNode("NetsecAsset", "a2")

        def __getitem__(self, key: str) -> str:
            if key == "relationship":
                return self
            return asset_id_map[key]

    class _FakeEdgeRecord:
        """One row of the edge query: the relationship plus both endpoint nodes.

        The query returns ``from_node``/``to_node`` explicitly -- a node reached through
        ``relationship.start_node`` is a stub with no properties, which is how every
        endpoint label came back empty -- so the fixture mirrors that RETURN instead of
        handing back the bare relationship.
        """

        def __init__(self) -> None:
            self.relationship = _FakeRel()
            self.from_node = self.relationship.start_node
            self.to_node = self.relationship.end_node

        def __getitem__(self, key: str):  # noqa: ANN202 - mirrors a Neo4j record
            if key in {"relationship", "from_node", "to_node"}:
                return getattr(self, key)
            raise KeyError(key)

    class _ExpandingSession(_FakeSession):
        def run(self, query: str, **params: object) -> list:
            if "expandConfig" in query or "apoc" in query:
                raise AssertionError("APOC must not be required")
            self.queries.append((query, params))
            if "relationships(path)" in query:
                return [_FakeEdgeRecord()]
            return [_FakeRecord()]

    driver.session_ = _ExpandingSession()
    result = graph.expand_asset_graph(engagement_id="eng-g-1", asset_ids=("a1",), max_hops=2)
    assert result["nodes"]
    assert result["edges"] and result["edges"][0]["type"] == "ASSET_RELATION"
    query = driver.session_.queries[-1][0] if driver.session_.queries else ""
    # Neo4j rejects parameter maps inside MATCH patterns; the hop limit must
    # be inlined as a literal integer.
    assert "..$max_hops" not in query
    assert "*1..2]-(other)" in query
