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


def test_target_graph_accepts_non_web_nodes_and_data_flows() -> None:
    graph = derive_target_graph(
        target="https://app.target.test/",
        evidence_facts=[
            {
                "fact_id": "fact-callback",
                "kind": "callback_received",
                "resource_kind": "callback",
                "resource_id": "callback:worker-1",
                "target": "https://worker.target.test/hook",
            }
        ],
        target_state={
            "service_findings": [
                {"host": "10.0.0.8", "port": 5432, "service": "postgresql", "version": "16"}
            ],
            "dependencies": [{"id": "pkg:cache-client@2.1", "locator": "package.json"}],
            "async_jobs": [{"id": "job-reindex", "locator": "https://app.target.test/jobs/reindex"}],
            "callbacks": [{"id": "worker-1", "locator": "https://worker.target.test/hook"}],
            "cloud_resources": [{"id": "bucket-public", "locator": "s3://tenant-bucket"}],
            "binary_modules": [{"id": "native-parser", "locator": "/usr/lib/parser.so"}],
            "data_stores": [{"id": "tenant-db", "locator": "postgres://tenant-db"}],
            "identity_providers": [{"id": "idp-main", "locator": "https://idp.target.test"}],
            "data_flows": [
                {
                    "flow_id": "flow-request-read",
                    "source": "https://app.target.test/jobs/reindex",
                    "sink": "tenant-db",
                    "kind": "data",
                    "data_class": "tenant_record",
                    "evidence_refs": ["ev-flow"],
                }
            ],
        },
    )

    kinds = {resource.kind for resource in graph.resources}
    assert {
        "service",
        "dependency",
        "async_job",
        "callback",
        "cloud_resource",
        "binary_module",
        "data_store",
        "identity_provider",
    } <= kinds
    assert any(resource.resource_id == "callback:worker-1" for resource in graph.resources)
    assert graph.flows[0].data_class == "tenant_record"
    assert graph.flows[0].evidence_refs == ("ev-flow",)
    assert graph.summary()["resource_kind_counts"]["service"] == 1
