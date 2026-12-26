from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from agent.kernel.arguments import CapabilityArgumentError  # noqa: E402
from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from agent.tools.cloud_graph_pack import inspect_cloud_exposure_graph  # noqa: E402
from netsec_control_plane.runtime_v3_assessment_registry import (  # noqa: E402
    coverage_blueprint,
    perspective_definition,
)
from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectRiskMode,
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_project_relations import (  # noqa: E402
    build_project_relations,
)
from netsec_control_plane.runtime_v3_project_read_model import (  # noqa: E402
    build_project_capability_results,
    build_project_read_model,
)
from netsec_control_plane.runtime_v3_resource_inventory import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunEventType,
    TaskSpec,
)
from tests.unit.runtime_v3_v46_support import run_agent_path  # noqa: E402


def _runtime(tmp_path: Path, *, packs: tuple[str, ...]) -> ToolRuntime:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(workspace=workspace)
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="v47-wave-b",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("https://app.example.test",)),
            resource_scopes=(
                "aws:123456789012",
                "azure:sub-1",
                "gcp:proj-1",
                "supply:org/repo",
            ),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )


def _task(*packs: str, task_type: str = "cloud") -> TaskSpec:
    return TaskSpec(
        task_id="task-v47-wave-b",
        objective="Project wave B capability evidence without a fixed workflow.",
        task_type=task_type,
        target="https://app.example.test",
        capability_packs=packs,
    )


def test_cloud_exposure_graph_normalizes_aws_azure_and_gcp_public_ingress(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path, packs=("cloud",))
    task = _task("cloud")
    aws_payload = json.dumps(
        {
            "SecurityGroups": [
                {
                    "GroupId": "sg-web",
                    "VpcId": "vpc-prod",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        },
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        },
                    ],
                }
            ],
            "NetworkInterfaces": [
                {
                    "NetworkInterfaceId": "eni-web-1",
                    "VpcId": "vpc-prod",
                    "Groups": [{"GroupId": "sg-web"}],
                    "Association": {"PublicIp": "203.0.113.10"},
                }
            ],
        }
    )
    observed = runtime.execute(
        run_id="run-cloud-exposure",
        step=0,
        task=task,
        capability_id="cloud.exposure.graph",
        arguments={
            "provider": "aws",
            "resource": "aws:123456789012",
            "data": aws_payload,
        },
    )
    assert observed.status == "ok", observed.model_dump(mode="json")
    assert observed.kind == "cloud_exposure_graph"
    assert observed.payload["public_exposure_count"] == 1
    normalized = normalize_observation(observed, project_id="proj-v47")
    assert normalized.unclassified is False
    assert {"cloud_policy", "network_exposure", "cloud_resource"} <= {
        item.asset_type for item in normalized.assets
    }
    assert any(
        item.relation_type == "exposes_publicly"
        and item.source_type == "cloud_policy"
        and "tcp/22" in item.target_value
        for item in normalized.relations
    )
    assert any(
        item.relation_type == "allows_ingress" for item in normalized.relations
    )
    assert any(item.signal_type == "cloud_public_ingress" for item in normalized.signals)
    assert normalized.coverage[0].surface == "cloud_exposure"
    assert "secret" not in json.dumps(normalized.model_dump(mode="json"))

    azure = json.dumps(
        {
            "value": [
                {
                    "id": "/subscriptions/sub-1/networkSecurityGroups/nsg-rdp",
                    "properties": {
                        "securityRules": [
                            {
                                "name": "allow-rdp",
                                "properties": {
                                    "direction": "Inbound",
                                    "access": "Allow",
                                    "protocol": "Tcp",
                                    "sourceAddressPrefix": "*",
                                    "destinationPortRange": "3389",
                                },
                            }
                        ]
                    },
                }
            ]
        }
    )
    azure_result = inspect_cloud_exposure_graph(
        {"provider": "azure", "data": azure},
        tmp_path / "workspace",
    )
    assert azure_result["payload"]["rules"][0]["public"] is True
    assert azure_result["payload"]["rules"][0]["ports"] == ["tcp/3389"]

    gcp = json.dumps(
        {
            "items": [
                {
                    "name": "allow-alt-http",
                    "network": "global/networks/default",
                    "direction": "INGRESS",
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["8080"]}],
                    "targetTags": ["web"],
                }
            ]
        }
    )
    gcp_result = inspect_cloud_exposure_graph(
        {"provider": "gcp", "data": gcp},
        tmp_path / "workspace",
    )
    assert gcp_result["payload"]["public_exposure_count"] == 1
    assert gcp_result["payload"]["rules"][0]["attached_resources"] == ["web"]

    with pytest.raises(CapabilityArgumentError):
        inspect_cloud_exposure_graph(
            {"provider": "aws", "data": '{"SecurityGroups":"bad"}'},
            tmp_path / "workspace",
        )
    denied = runtime.execute(
        run_id="run-cloud-denied",
        step=0,
        task=task,
        capability_id="cloud.exposure.graph",
        arguments={
            "provider": "aws",
            "resource": "aws:999999999999",
            "data": aws_payload,
        },
    )
    assert denied.status == "blocked"
    assert denied.error_code == "scope_denied"


def test_source_graph_projects_entities_relations_and_scope_blueprint(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "pkg").mkdir(parents=True, exist_ok=True)
    (workspace / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (workspace / "pkg" / "helper.py").write_text(
        "def used():\n    return 1\n",
        encoding="utf-8",
    )
    (workspace / "pkg" / "main.py").write_text(
        "from pkg.helper import used\n\n"
        "def entry():\n"
        "    return used()\n",
        encoding="utf-8",
    )
    runtime = _runtime(tmp_path, packs=("whitebox-sourcegraph",))
    observed = runtime.execute(
        run_id="run-source-graph",
        step=0,
        task=_task("whitebox-sourcegraph", task_type="whitebox"),
        capability_id="discovery.source.graph",
        arguments={"path": "."},
    )
    assert observed.status == "ok", observed.model_dump(mode="json")
    normalized = normalize_observation(observed, project_id="proj-v47")
    assert normalized.unclassified is False
    assert {"source_repository", "source_file", "source_module", "source_symbol"} <= {
        item.asset_type for item in normalized.assets
    }
    assert {"imports", "calls", "contains"} <= {
        item.relation_type for item in normalized.relations
    }
    assert any(
        item.surface == "source_graph" and item.state == "observed"
        for item in normalized.coverage
    )
    assert perspective_definition("source_code").v41_active is True
    assert {item.dimension_id for item in coverage_blueprint("source_code.v1").dimensions} >= {
        "source_inventory",
        "source_graph",
        "source_changes",
    }

    result, ledger = run_agent_path(
        runtime=runtime,
        task=_task("whitebox-sourcegraph", task_type="whitebox"),
        capability_id="discovery.source.graph",
        arguments={"path": "."},
        run_id="agent-v47-source-graph",
    )
    assert result.status.value == "succeeded"
    assert len(ledger.evidence_records()) >= 1


def test_source_graph_and_adversarial_telemetry_are_not_unclassified() -> None:
    from netsec_runtime_v3_contracts import Observation

    source_observation = Observation(
        observation_id="obs-source",
        run_id="run-source",
        step=0,
        kind="source_graph",
        source_capability="discovery.source.graph",
        trust_level="capability",
        summary="source graph",
        payload={
            "root": ".",
            "files": [{"path": "main.py", "module": "main", "language": "python"}],
            "symbols": [{"id": "main:entry", "name": "entry", "path": "main.py", "line": 1}],
            "imports": [
                {
                    "from": "main",
                    "target": "os",
                    "kind": "import",
                    "path": "main.py",
                    "line": 1,
                    "resolved": False,
                    "resolved_target": "",
                }
            ],
            "calls": [],
            "edges": [],
            "external_or_unresolved_imports": ["os"],
            "truncated": False,
        },
    )
    source_norm = normalize_observation(source_observation)
    assert source_norm.unclassified is False
    assert any(item.asset_type == "source_symbol" for item in source_norm.assets)
    assert any(item.relation_type == "imports" for item in source_norm.relations)

    telemetry_observation = Observation(
        observation_id="obs-telemetry",
        run_id="run-telemetry",
        step=0,
        kind="adversarial_telemetry",
        source_capability="adversarial.telemetry.jsonl",
        trust_level="capability",
        summary="telemetry summary",
        payload={
            "event_count": 5,
            "providers": {"aws": 5},
            "actions": {"AssumedRole": 5},
            "outcomes": {"success": 5},
            "notable_events": [{"action": "AssumeRole"}],
            "truncated_input": False,
        },
    )
    telemetry_norm = normalize_observation(telemetry_observation)
    assert telemetry_norm.unclassified is False
    assert any(item.asset_type == "telemetry_source" for item in telemetry_norm.assets)
    assert any(
        item.signal_type == "adversarial_notable_events"
        for item in telemetry_norm.signals
    )
    assert telemetry_norm.coverage[0].surface == "adversarial_telemetry"

    cloud_cli_observation = Observation(
        observation_id="obs-cloud-cli",
        run_id="run-cloud-cli",
        step=0,
        kind="cloud_cli",
        source_capability="cloud.cli.run",
        trust_level="capability",
        summary="aws sts get-caller-identity",
        target="aws:123456789012",
        payload={"exit_code": 0, "stdout": "{}", "stderr": ""},
    )
    cloud_cli_norm = normalize_observation(cloud_cli_observation)
    assert cloud_cli_norm.unclassified is False
    assert cloud_cli_norm.coverage[0].surface == "cloud_cli"
    assert any(item.asset_type == "cloud_scope" for item in cloud_cli_norm.assets)
    assert any(item.signal_type == "cloud_cli_result" for item in cloud_cli_norm.signals)

    ldif_observation = Observation(
        observation_id="obs-ldif",
        run_id="run-ldif",
        step=0,
        kind="ad_ldif_directory",
        source_capability="ad.ldap.ldif.inspect",
        trust_level="capability",
        summary="LDIF directory export",
        payload={
            "entries": [
                {
                    "dn": "CN=alice,OU=Users,DC=example,DC=test",
                    "object_classes": ["user"],
                    "attributes": {
                        "samaccountname": ["alice"],
                        "memberof": ["CN=Admins,OU=Groups,DC=example,DC=test"],
                    },
                }
            ]
        },
    )
    ldif_norm = normalize_observation(ldif_observation)
    assert any(item.asset_type == "identity" and item.value == "alice" for item in ldif_norm.assets)
    assert any(
        item.relation_type == "member_of"
        and item.source_value == "alice"
        and "Admins" in item.target_value
        for item in ldif_norm.relations
    )


def test_project_read_model_persists_cloud_supply_and_source_graph_projection(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path, packs=("cloud", "supply-chain", "whitebox-sourcegraph"))
    db_path = tmp_path / "product.sqlite3"
    product_store = RuntimeV3ProductStore(db_path)
    runtime_store = RuntimeV3SQLiteStore(db_path)
    inventory = ResourceInventory(
        capability_packs=("cloud", "supply-chain", "whitebox-sourcegraph"),
        environment_profiles=("kali-full",),
        default_capability_packs=("cloud", "supply-chain", "whitebox-sourcegraph"),
        default_environment_profile="kali-full",
    )
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-wave-b",
        project_id="proj-wave-b",
        title="Wave B graph project",
        allowed_roots=("https://app.example.test",),
        risk_mode=ProjectRiskMode.MANUAL_REVIEW,
    )
    _record, config = product_store.create_project(
        "proj-wave-b",
        scope,
        owner_user_id=None,
        resource_policy=default_project_resource_policy(inventory),
        assessment_focus=("cloud", "supply_chain", "source_code"),
    )
    task = TaskSpec(
        task_id="task-wave-b-project",
        objective="Persist wave B graph results.",
        task_type="general",
        target="https://app.example.test",
        resource_scope_targets=(
            "aws:123456789012",
            "supply:org/repo",
        ),
        capability_packs=("cloud", "supply-chain", "whitebox-sourcegraph"),
        metadata={
            "project_id": "proj-wave-b",
            "work_session_id": "ws-wave-b",
        },
    )
    runtime_store.create_run("run-wave-b-project", task)
    cloud = runtime.execute(
        run_id="run-wave-b-project",
        step=0,
        task=task,
        capability_id="cloud.readonly.inventory",
        arguments={
            "provider": "aws",
            "resource": "aws:123456789012",
            "data": json.dumps(
                {
                    "ResourceTagMappingList": [
                        {"ResourceARN": "arn:aws:s3:::assets-bucket", "Tags": []}
                    ]
                }
            ),
        },
    )
    supply = runtime.execute(
        run_id="run-wave-b-project",
        step=1,
        task=task,
        capability_id="supply_chain.entity.project",
        arguments={
            "kind": "sbom",
            "data": json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {"type": "library", "name": "alpha", "version": "1.0"}
                    ],
                    "dependencies": [],
                }
            ),
        },
    )
    for index, observation in enumerate((cloud, supply)):
        runtime_store.append_event(
            "run-wave-b-project",
            RunEventType.OBSERVATION_RECORDED,
            {"observation": observation.model_dump(mode="json")},
            idempotency_key=f"wave-b-observation-{index}",
        )
    model = build_project_read_model(
        "proj-wave-b",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert any(
        item.asset_type == "cloud_resource"
        and "cloud_inventory" in item.result_kinds
        and "cloud.readonly.inventory" in item.capabilities
        for item in model.assets
    )
    assert any(
        item.asset_type == "package"
        and "supply_chain_entities" in item.result_kinds
        for item in model.assets
    )
    assert any(item.surface == "cloud_inventory" for item in model.coverage)
    results = build_project_capability_results(
        "proj-wave-b",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    relations = build_project_relations("proj-wave-b", results)
    assert any(
        item.relation_type == "contains"
        and "cloud_inventory" in item.result_kinds
        for item in relations
    )


def test_assets_view_uses_generic_perspective_projection_and_has_bilingual_labels() -> None:
    assets = (ROOT / "apps" / "web" / "src" / "features" / "assets" / "AssetsPage.tsx").read_text(
        encoding="utf-8"
    )
    assert "activePerspective" in assets
    assert "r4.assets.filterPerspective" in assets
    assert "result_kinds" in assets
    assert 'perspective_id === "attack_surface"' not in assets
    locales = (ROOT / "apps" / "web" / "src" / "locales" / "r4Assessment.ts").read_text(
        encoding="utf-8"
    )
    for key in (
        "assessment.blueprint.hostAd.title",
        "assessment.blueprint.sourceCode.title",
        "r4.asset.type.source_symbol",
        "r4.asset.type.network_exposure",
    ):
        assert locales.count(f'"{key}"') == 2


def test_binary_forensics_and_vulnerability_outputs_project_typed_assets() -> None:
    from netsec_runtime_v3_contracts import Observation

    binary = Observation(
        observation_id="obs-binary",
        run_id="run-binary",
        step=0,
        kind="binary_pe",
        source_capability="binary.pe.inspect",
        trust_level="capability",
        summary="PE x86_64",
        payload={
            "format": "pe",
            "source": "workspace:app.exe",
            "size": 4096,
            "valid": True,
            "machine": "x86_64",
            "truncated": False,
        },
    )
    binary_norm = normalize_observation(binary)
    assert binary_norm.unclassified is False
    assert any(
        item.asset_type == "binary_artifact"
        and item.value == "workspace:app.exe"
        and item.attributes.get("format") == "pe"
        for item in binary_norm.assets
    )

    forensic = Observation(
        observation_id="obs-forensics",
        run_id="run-forensics",
        step=0,
        kind="forensics_disk_layout",
        source_capability="forensics.disk.layout.inspect",
        trust_level="capability",
        summary="disk layout",
        payload={
            "format": "mbr",
            "source": "workspace:disk.img",
            "recognized": True,
            "partition_count": 2,
            "truncated": False,
        },
    )
    forensic_norm = normalize_observation(forensic)
    assert any(
        item.asset_type == "forensic_artifact" and item.value == "workspace:disk.img"
        for item in forensic_norm.assets
    )
    assert any(item.surface == "forensics" for item in forensic_norm.coverage)

    sarif = Observation(
        observation_id="obs-sarif",
        run_id="run-sarif",
        step=0,
        kind="vuln_sarif_report",
        source_capability="vuln.sarif.inspect",
        trust_level="capability",
        summary="SARIF report",
        payload={
            "source": "workspace:report.sarif",
            "version": "2.1.0",
            "total_results": 1,
            "truncated": False,
            "rules": [{"id": "CWE-89"}],
            "results": [
                {
                    "rule_id": "CWE-89",
                    "level": "error",
                    "kind": "fail",
                    "message": "SQL injection candidate",
                    "locations": [
                        {
                            "uri": "src/db.py",
                            "region": {"start_line": 42, "end_line": 43},
                        }
                    ],
                    "code_flows": [],
                    "suppressions": [],
                    "truncated": False,
                }
            ],
        },
    )
    sarif_norm = normalize_observation(sarif)
    assert any(
        item.asset_type == "vulnerability"
        and item.value == "CWE-89:src/db.py:42"
        for item in sarif_norm.assets
    )
    assert sarif_norm.coverage[0].surface == "vulnerability"

    osv = Observation(
        observation_id="obs-osv",
        run_id="run-osv",
        step=0,
        kind="supply_chain_osv_records",
        source_capability="supply_chain.osv.inspect",
        trust_level="capability",
        summary="OSV records",
        payload={
            "source": "workspace:osv.json",
            "record_count": 1,
            "truncated": False,
            "issues": [],
            "records": [
                {
                    "id": "GHSA-test-1234",
                    "summary": "prototype pollution",
                    "aliases": ["CVE-2026-0001"],
                    "severity": ["HIGH"],
                    "affected": [
                        {
                            "package": {
                                "ecosystem": "npm",
                                "name": "alpha",
                            }
                        }
                    ],
                    "truncated": False,
                }
            ],
        },
    )
    osv_norm = normalize_observation(osv)
    assert {"advisory", "package"} <= {item.asset_type for item in osv_norm.assets}
    assert any(
        item.relation_type == "affects"
        and item.source_value == "GHSA-test-1234"
        and item.target_value == "npm:alpha"
        for item in osv_norm.relations
    )


def test_cloud_cli_preflight_and_quickjs_route_are_truthful(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from agent.runtime import capabilities as capability_module

    class _Runner:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del argv, cwd, env, input_text
            raise AssertionError("preflight must not execute a process")

    registry = build_domain_pack_registry(
        workspace=tmp_path / "workspace",
        process_runner=_Runner(),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="preflight-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        limits={
            "available_providers": [
                "native_process",
                "python_runtime",
                "quickjs_runtime",
            ]
        },
    )
    task = TaskSpec(
        task_id="task-preflight",
        objective="Check provider dependency preflight.",
        task_type="general",
        capability_packs=("cloud", "exec-whitebox"),
        capability_ids=("cloud.cli.run", "quickjs.execute"),
    )

    monkeypatch.setattr(
        capability_module.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"aws", "az", "kubectl", "qjs"} else None,
    )
    partial = {
        item.capability_id: item for item in registry.preflight(task, environment)
    }
    assert partial["cloud.cli.run"].status == "unverified"
    assert "gcloud" in partial["cloud.cli.run"].reason
    assert partial["quickjs.execute"].status == "available"

    monkeypatch.setattr(
        capability_module.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"aws", "az", "gcloud", "kubectl", "qjs"} else None,
    )
    complete = {
        item.capability_id: item for item in registry.preflight(task, environment)
    }
    assert complete["cloud.cli.run"].status == "available"

    monkeypatch.setattr(capability_module.shutil, "which", lambda _name: None)
    missing = {
        item.capability_id: item for item in registry.preflight(task, environment)
    }
    assert missing["cloud.cli.run"].status == "unavailable"
    assert "aws" in missing["cloud.cli.run"].reason
    assert missing["quickjs.execute"].status == "unavailable"
