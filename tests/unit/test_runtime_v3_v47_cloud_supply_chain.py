from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunStatus,
    TaskSpec,
)
from tests.unit.runtime_v3_v46_support import run_agent_path  # noqa: E402


def _runtime(tmp_path: Path) -> ToolRuntime:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(workspace=workspace)
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="v47-cloud-supply",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://app.example.test",)),
            resource_scopes=(
                "aws:123456789012",
                "azure:sub-1",
                "gcp:proj-1",
            ),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )


def _task(*packs: str) -> TaskSpec:
    return TaskSpec(
        task_id="task-v47-cloud-supply",
        objective="Project cloud and supply-chain graph evidence.",
        task_type="cloud",
        target="https://app.example.test",
        capability_packs=packs,
    )


def test_cloud_inventory_and_iam_relationships_are_scoped_and_graph_projectable(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    task = _task("cloud")
    inventory = json.dumps(
        {
            "ResourceTagMappingList": [
                {
                    "ResourceARN": "arn:aws:ec2:us-east-1:123456789012:instance/i-abc",
                    "Tags": [{"Key": "environment", "Value": "prod-secret"}],
                },
                {
                    "ResourceARN": "arn:aws:s3:::bucket-one",
                    "Tags": [],
                },
            ]
        }
    )
    observed = runtime.execute(
        run_id="run-cloud-inventory",
        step=0,
        task=task,
        capability_id="cloud.readonly.inventory",
        arguments={
            "provider": "aws",
            "resource": "aws:123456789012",
            "data": inventory,
        },
    )

    assert observed.status == "ok", observed.model_dump(mode="json")
    assert observed.kind == "cloud_inventory"
    assert observed.payload["returned_count"] == 2
    assert observed.payload["resources"][0]["tag_keys"] == ["environment"]
    assert "prod-secret" not in json.dumps(observed.model_dump(mode="json"))
    normalized = normalize_observation(observed, project_id="proj-v47")
    assert normalized.unclassified is False
    assert {"cloud_scope", "cloud_resource"} <= {
        asset.asset_type for asset in normalized.assets
    }
    assert any(
        relation.relation_type == "contains"
        and relation.source_type == "cloud_scope"
        and relation.target_type == "cloud_resource"
        for relation in normalized.relations
    )
    assert normalized.coverage[0].surface == "cloud_inventory"

    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ReadWriteData",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:role/analyst"},
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "arn:aws:s3:::data-bucket/object",
                },
                {
                    "Sid": "AssumeTarget",
                    "Effect": "Allow",
                    "Principal": "arn:aws:iam::123456789012:role/operator",
                    "Action": "sts:AssumeRole",
                    "Resource": "arn:aws:iam::123456789012:role/target",
                },
                {
                    "Sid": "WildcardDeny",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "*",
                    "Resource": "*",
                },
            ],
        }
    )
    iam = runtime.execute(
        run_id="run-cloud-iam",
        step=0,
        task=task,
        capability_id="cloud.iam.relationship.analyze",
        arguments={
            "resource": "aws:123456789012",
            "name": "analyst-policy",
            "data": policy,
        },
    )

    assert iam.status == "ok", iam.model_dump(mode="json")
    iam_normalized = normalize_observation(iam, project_id="proj-v47")
    relation_types = {item.relation_type for item in iam_normalized.relations}
    assert {"governs", "grants_access", "can_read", "can_write", "can_assume"} <= relation_types
    assert any(item.signal_type == "cloud_iam_wildcard_statements" for item in iam_normalized.signals)
    assert all(
        item.target_value != "*" for item in iam_normalized.relations
    )

    denied = runtime.execute(
        run_id="run-cloud-denied",
        step=0,
        task=task,
        capability_id="cloud.readonly.inventory",
        arguments={
            "provider": "aws",
            "resource": "aws:999999999999",
            "data": inventory,
        },
    )
    assert denied.error_code in {ActionErrorCode.SCOPE_DENIED, ActionErrorCode.POLICY_BLOCKED}


def test_cloud_inventory_normalizes_azure_and_gcp_exports(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    task = _task("cloud")
    azure = json.dumps(
        {
            "data": [
                {
                    "id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
                    "name": "vm1",
                    "type": "microsoft.compute/virtualmachines",
                    "subscriptionId": "sub-1",
                    "resourceGroup": "rg",
                    "location": "eastus",
                    "tags": {"owner": "team-secret"},
                }
            ]
        }
    )
    gcp = json.dumps(
        {
            "assets": [
                {
                    "name": "//compute.googleapis.com/projects/proj-1/zones/us-central1-a/instances/vm-two",
                    "assetType": "compute.googleapis.com/Instance",
                    "ancestors": ["projects/proj-1", "folders/1"],
                    "resource": {"location": "us-central1-a", "labels": {"env": "prod"}},
                }
            ]
        }
    )
    for provider, data, resource in (
        ("azure", azure, "azure:sub-1"),
        ("gcp", gcp, "gcp:proj-1"),
    ):
        observed = runtime.execute(
            run_id=f"run-{provider}",
            step=0,
            task=task,
            capability_id="cloud.readonly.inventory",
            arguments={"provider": provider, "resource": resource, "data": data},
        )
        assert observed.status == "ok", (provider, observed.model_dump(mode="json"))
        assert observed.payload["resources"][0]["provider"] == provider
        assert observed.payload["resources"][0]["tag_keys"] in (["owner"], ["env"])

    malformed = runtime.execute(
        run_id="run-cloud-bad",
        step=0,
        task=task,
        capability_id="cloud.readonly.inventory",
        arguments={
            "provider": "aws",
            "resource": "aws:123456789012",
            "data": "{not-json",
        },
    )
    assert malformed.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_supply_chain_entities_relations_and_provenance_close_the_graph(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    task = _task("supply-chain")
    lock = json.dumps(
        {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/alpha": {
                    "version": "1.0.0",
                    "resolved": "https://registry.example/alpha",
                },
                "node_modules/beta": {"version": "2.0.0", "dev": True},
            },
        }
    )
    entities = runtime.execute(
        run_id="run-sc-entities",
        step=0,
        task=task,
        capability_id="supply_chain.entity.project",
        arguments={"kind": "lock", "data": lock},
    )
    assert entities.status == "ok", entities.model_dump(mode="json")
    entity_norm = normalize_observation(entities, project_id="proj-v47")
    assert {asset.asset_type for asset in entity_norm.assets} >= {
        "supply_manifest",
        "package",
    }
    assert next(
        asset for asset in entity_norm.assets if asset.asset_type == "package"
    ).attributes["ecosystem"] == "npm"

    sbom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "name": "alpha",
                    "version": "1.0.0",
                    "purl": "pkg:npm/alpha@1.0.0",
                },
                {
                    "type": "library",
                    "name": "beta",
                    "version": "2.0.0",
                    "purl": "pkg:npm/beta@2.0.0",
                },
                {
                    "type": "library",
                    "name": "gamma",
                    "version": "3.0.0",
                    "purl": "pkg:npm/gamma@3.0.0",
                },
            ],
            "dependencies": [
                {"ref": "pkg:npm/alpha@1.0.0", "dependsOn": ["pkg:npm/beta@2.0.0"]},
                {"ref": "pkg:npm/beta@2.0.0", "dependsOn": ["pkg:npm/missing@9.0.0"]},
            ],
        }
    )
    relations = runtime.execute(
        run_id="run-sc-relations",
        step=0,
        task=task,
        capability_id="supply_chain.relation.dependsOn",
        arguments={"kind": "sbom", "data": sbom},
    )
    assert relations.status == "ok", relations.model_dump(mode="json")
    assert relations.payload["unresolved_edge_count"] == 1
    relation_norm = normalize_observation(relations, project_id="proj-v47")
    assert any(
        item.relation_type == "depends_on"
        and item.source_value == "npm:alpha@1.0.0"
        and item.target_value == "npm:beta@2.0.0"
        for item in relation_norm.relations
    )
    assert not any("missing" in item.target_value for item in relation_norm.relations)
    assert any(
        item.signal_type == "supply_chain_unresolved_edges"
        for item in relation_norm.signals
    )

    provenance = json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "ghcr.io/org/app:1.0",
                    "digest": {"sha256": "a" * 64},
                }
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://github.com/slsa-framework/slsa-github-generator/generic@v1",
                    "resolvedDependencies": [
                        {
                            "uri": "git+https://github.com/org/repo@refs/tags/v1",
                            "digest": {"sha1": "b" * 40},
                        }
                    ],
                },
                "runDetails": {
                    "builder": {"id": "https://github.com/actions/runner/github-hosted"}
                },
            },
        }
    )
    built = runtime.execute(
        run_id="run-sc-provenance",
        step=0,
        task=task,
        capability_id="supply_chain.build.provenance",
        arguments={"data": provenance},
    )
    assert built.status == "ok", built.model_dump(mode="json")
    built_norm = normalize_observation(built, project_id="proj-v47")
    assert {asset.asset_type for asset in built_norm.assets} >= {
        "build_artifact",
        "build_material",
        "builder",
    }
    assert {item.relation_type for item in built_norm.relations} >= {
        "built_from",
        "built_by",
    }
    assert not any(item.relation_type == "signed_by" for item in built_norm.relations)

    unsupported = runtime.execute(
        run_id="run-sc-unsupported",
        step=1,
        task=task,
        capability_id="supply_chain.build.provenance",
        arguments={"data": '{"not":"slsa"}'},
    )
    assert unsupported.status == "unknown"
    unsupported_norm = normalize_observation(unsupported, project_id="proj-v47")
    assert unsupported_norm.assets == ()
    assert unsupported_norm.coverage[0].state == "unknown"
    assert any(
        item.signal_type == "supply_chain_provenance_unsupported"
        for item in unsupported_norm.signals
    )


def test_supply_chain_capability_runs_through_shared_agent_kernel(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    task = _task("supply-chain")
    sbom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{"type": "library", "name": "alpha", "version": "1.0.0"}],
            "dependencies": [],
        }
    )
    result, ledger = run_agent_path(
        runtime=runtime,
        task=task,
        capability_id="supply_chain.entity.project",
        arguments={"kind": "sbom", "data": sbom},
        run_id="agent-v47-supply",
    )
    assert result.status == RunStatus.SUCCEEDED
    assert len(ledger.evidence_records()) >= 1


def test_v47_cloud_supply_chain_labels_are_bilingual() -> None:
    kinds = (ROOT / "apps" / "web" / "src" / "locales" / "runtimeV3Kinds.ts").read_text(
        encoding="utf-8"
    )
    assessment = (ROOT / "apps" / "web" / "src" / "locales" / "r4Assessment.ts").read_text(
        encoding="utf-8"
    )
    for kind in (
        "cloud_inventory",
        "cloud_iam_relationships",
        "supply_chain_entities",
        "supply_chain_relations",
        "supply_chain_build_provenance",
    ):
        assert kinds.count(f'"runtimeV3.observationKind.{kind}"') == 2
    for capability in (
        "cloud.readonly.inventory",
        "cloud.iam.relationship.analyze",
        "supply_chain.entity.project",
        "supply_chain.relation.dependsOn",
        "supply_chain.build.provenance",
    ):
        assert kinds.count(f'"runtimeV3.capability.{capability}"') == 2
    for asset_type in (
        "package",
        "supply_manifest",
        "sbom_document",
        "build_artifact",
        "build_material",
        "builder",
        "cloud_scope",
        "cloud_identity",
    ):
        assert assessment.count(f'"r4.asset.type.{asset_type}"') == 2
    for relation in (
        "governs",
        "grants_access",
        "can_assume",
        "depends_on",
        "built_from",
        "built_by",
    ):
        assert assessment.count(f'"r4.relation.{relation}"') == 2
    for key in (
        "assessment.blueprint.cloud.title",
        "assessment.blueprint.cloud.dimensions.inventory",
        "assessment.blueprint.supplyChain.title",
        "assessment.blueprint.supplyChain.dimensions.relations",
    ):
        assert assessment.count(f'"{key}"') == 2
