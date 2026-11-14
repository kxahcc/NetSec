from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_domain_contract import (  # noqa: E402
    CompletionPolicy,
    canonical_completion_depth,
    derive_target_graph,
    effect_kind_for_claim,
)


def test_target_graph_derives_actors_inputs_and_trust_boundaries() -> None:
    graph = derive_target_graph(
        target="http://target.test/",
        discovered_endpoints=[
            {"endpoint": "http://target.test/admin/users", "method": "GET"}
        ],
        input_points=[
            {
                "endpoint": "http://target.test/admin/users",
                "method": "POST",
                "name": "role",
            }
        ],
        target_state={
            "auth_context": {
                "identities": [{"identity_id": "admin", "roles": ["admin"]}],
                "sessions": [
                    {
                        "session_id": "session-admin",
                        "identity_id": "admin",
                        "authenticated": True,
                    }
                ],
            }
        },
    )

    assert {actor.actor_id for actor in graph.actors} == {
        "actor:anonymous",
        "admin",
    }
    assert any(resource.kind == "input" for resource in graph.resources)
    assert any(boundary.kind == "authentication" for boundary in graph.boundaries)
    assert any(relation.kind == "contains" for relation in graph.relations)
    assert any(relation.kind == "authenticates" for relation in graph.relations)
    assert graph.summary(limit=6)["resource_count"] == len(graph.resources)
    assert graph.summary(limit=1)["relation_count"] == len(graph.relations)


def test_effect_contract_accepts_unknown_mechanisms_without_a_class_catalog() -> None:
    assert effect_kind_for_claim({"claim_class": "sqli"}) == "data_access"
    assert effect_kind_for_claim(
        {"claim_class": "custom_supply_chain", "effect_kind": "dependency_compromise"}
    ) == "dependency_compromise"
    assert effect_kind_for_claim({"claim_class": "new_mechanism"}) == "custom"


def test_completion_policy_is_a_typed_depth_contract() -> None:
    discovery = CompletionPolicy.default_for(requested_depth="discovery")
    impact = CompletionPolicy.default_for(requested_depth="deep")

    assert discovery.requested_depth == "discovery"
    assert discovery.deferred_endpoint_priority_floor == 55
    assert impact.requested_depth == "impact"
    assert impact.deferred_endpoint_priority_floor == 10
    assert impact.model_dump(mode="json")["schema_version"] == (
        "netsec.host_completion_policy/1"
    )
    assert canonical_completion_depth("direct") == "discovery"
    assert canonical_completion_depth("standard") == "validation"
    assert canonical_completion_depth("deep") == "impact"
