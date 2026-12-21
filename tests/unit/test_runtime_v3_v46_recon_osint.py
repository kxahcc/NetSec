from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

import agent.tools.recon_intel_pack as recon_pack  # noqa: E402
from agent.kernel.arguments import CapabilityArgumentError  # noqa: E402
from agent.providers.providers import HttpAdapter, ProcessResult  # noqa: E402
from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_capability_results import normalize_observation  # noqa: E402
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectRiskMode,
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore  # noqa: E402
from netsec_control_plane.runtime_v3_project_read_model import (  # noqa: E402
    build_project_capability_results,
    build_project_read_model,
)
from netsec_control_plane.runtime_v3_project_relations import (  # noqa: E402
    build_project_relation_projection,
)
from netsec_control_plane.runtime_v3_resource_inventory import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunStatus,
    RunEventType,
    TaskSpec,
    TerminationReason,
)
from tests.unit.runtime_v3_v46_support import run_agent_path  # noqa: E402


NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack" reason_ttl="64"/>
    <address addr="192.0.2.7" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.test" type="user"/></hostnames>
    <ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
      <service name="https" product="nginx" version="1.25" method="probed" conf="10"/>
    </port></ports>
  </host>
  <runstats><finished time="1766300000" elapsed="1.25" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


class RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, argv, *, cwd=None, env=None, input_text=None):
        del cwd, env, input_text
        self.calls.append([str(item) for item in argv])
        if str(argv[0]) == "nmap":
            return ProcessResult(exit_code=0, stdout=NMAP_XML, stderr="")
        return ProcessResult(exit_code=1, stdout="", stderr="unexpected command")


def _rdap_transport(method: str, url: str, **kwargs):
    del method, kwargs

    def response(payload: dict):
        return {
            "status": 200,
            "headers": {"content-type": "application/rdap+json"},
            "body": json.dumps(payload).encode("utf-8"),
            "url": url,
        }

    if url.endswith("/dns.json"):
        return response({"services": [[["test"], ["https://rdap.example.test/registry/"]]]})
    if url.endswith("/ipv4.json"):
        return response({"services": [[["192.0.2.0/24"], ["https://rdap.example.test/registry/"]]]})
    if url.endswith("/asn.json"):
        return response({"services": [[["64500-64510"], ["https://rdap.example.test/registry/"]]]})
    if url.endswith("/domain/app.example.test"):
        return response(
            {
                "handle": "DOM-APP-TEST",
                "ldhName": "app.example.test",
                "status": ["active"],
                "country": "ZZ",
                "nameservers": [{"ldhName": "ns1.example.test"}],
                "entities": [
                    {
                        "handle": "ORG-1",
                        "roles": ["registrant"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Example Registrar"],
                                ["org", {}, "text", "Example Org"],
                            ],
                        ],
                    }
                ],
                "events": [{"eventAction": "registration", "eventDate": "2025-01-02T03:04:05Z"}],
            }
        )
    if url.endswith("/autnum/64500"):
        return response(
            {
                "handle": "AS64500",
                "name": "EXAMPLE-NET",
                "country": "ZZ",
                "cidr0_cidrs": [
                    {"v4Prefix": "192.0.2.0", "v4Length": 24},
                    {"v6Prefix": "2001:db8::", "v6Length": 32},
                ],
                "entities": [
                    {
                        "handle": "ORG-1",
                        "roles": ["registrant"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Example Registrar"],
                                ["org", {}, "text", "Example Org"],
                            ],
                        ],
                    }
                ],
                "events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"}],
            }
        )
    return {"status": 404, "headers": {}, "body": b"{}", "url": url}


def _runtime(
    tmp_path: Path,
    *,
    runner=None,
    transport=_rdap_transport,
    dns_resolver=None,
):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=transport,
        process_runner=runner or RecordingRunner(),
        dns_resolver=dns_resolver
        or (lambda host, port: ("93.184.216.34",)),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave-a-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("app.example.test", "192.0.2.0/24")),
            resource_scopes=("asn:AS64500",),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    return workspace, registry, runtime


def _task(*packs: str, target: str = "app.example.test") -> TaskSpec:
    return TaskSpec(
        task_id="task-v46-recon",
        objective="Exercise V4.6 recon and OSINT capabilities.",
        task_type="recon",
        target=target,
        capability_packs=tuple(packs),
        resource_scope_targets=("asn:AS64500",),
    )


def test_recon_rdap_asn_and_nmap_providers_use_real_registry_and_normalizers(tmp_path: Path) -> None:
    runner = RecordingRunner()
    workspace, registry, runtime = _runtime(tmp_path, runner=runner)
    task = _task("recon-intel", "recon-active")

    rdap = runtime.execute(
        run_id="run-recon",
        step=0,
        task=task,
        capability_id="recon.rdap.lookup",
        arguments={"target": "app.example.test"},
    )
    asn = runtime.execute(
        run_id="run-recon",
        step=1,
        task=task,
        capability_id="recon.asn.inspect",
        arguments={"target": "asn:AS64500"},
    )
    scan = runtime.execute(
        run_id="run-recon",
        step=2,
        task=task,
        capability_id="recon.nmap.scan",
        arguments={
            "target": "192.0.2.0/24",
            "ports": "443",
            "service_detection": True,
        },
    )

    assert rdap.status == "ok"
    assert rdap.kind == "recon_rdap_record"
    assert rdap.payload["record"]["handle"] == "DOM-APP-TEST"
    assert asn.status == "ok"
    assert asn.payload["record"]["cidrs"] == ["192.0.2.0/24", "2001:db8::/32"]
    assert scan.status == "ok"
    assert scan.payload["open_port_count"] == 1
    assert runner.calls == [
        [
            "nmap", "-oX", "-", "-n", "-Pn", "--max-rate", "200", "--max-retries", "1",
            "--host-timeout", "120s", "-sV", "--version-light", "-p", "443", "192.0.2.0/24",
        ]
    ]

    rdap_result = normalize_observation(rdap, project_id="project-v46")
    asn_result = normalize_observation(asn, project_id="project-v46")
    scan_result = normalize_observation(scan, project_id="project-v46")

    assert rdap_result.unclassified is False
    assert {asset.asset_type for asset in rdap_result.assets} >= {
        "domain",
        "organization",
        "registry_entity",
    }
    assert {relation.relation_type for relation in rdap_result.relations} >= {
        "name_server_for",
        "attributed_to_org",
    }
    assert asn_result.unclassified is False
    assert {asset.asset_type for asset in asn_result.assets} >= {"asn", "cidr", "organization"}
    assert {relation.relation_type for relation in asn_result.relations} >= {
        "announces",
        "operated_by",
        "attributed_to_entity",
    }
    assert scan_result.unclassified is False
    assert any(
        relation.relation_type == "exposes_service" and relation.target_value == "tcp://192.0.2.7:443"
        for relation in scan_result.relations
    )
    assert registry._capabilities["recon.nmap.scan"].metadata["binary"] == "nmap"
    assert workspace.is_dir()


def test_recon_scope_is_enforced_before_provider_execution(tmp_path: Path) -> None:
    runner = RecordingRunner()
    _workspace, _registry, runtime = _runtime(tmp_path, runner=runner)
    task = _task("recon-intel", "recon-active")

    denied = runtime.execute(
        run_id="run-recon-denied",
        step=0,
        task=task,
        capability_id="recon.rdap.lookup",
        arguments={"target": "outside.example.test"},
    )
    assert denied.error_code == ActionErrorCode.SCOPE_DENIED
    assert runner.calls == []

    denied_asn = runtime.execute(
        run_id="run-recon-denied-asn",
        step=0,
        task=task,
        capability_id="recon.asn.inspect",
        arguments={"target": "asn:AS64999"},
    )
    assert denied_asn.error_code == ActionErrorCode.SCOPE_DENIED


def test_rdap_registry_urls_reject_private_dns_resolution_and_redirects() -> None:
    with pytest.raises(CapabilityArgumentError, match="public addresses"):
        recon_pack._safe_https_registry_url(
            "https://rdap.example.test/registry/",
            resolver=lambda _host, _port: ("10.0.0.7",),
        )
    with pytest.raises(CapabilityArgumentError, match="public addresses"):
        recon_pack._safe_https_registry_url(
            "https://rdap.example.test/registry/",
            resolver=lambda _host, _port: ("93.184.216.34", "127.0.0.1"),
        )
    assert recon_pack._safe_https_registry_url(
        "https://rdap.example.test/registry",
        resolver=lambda _host, _port: ("93.184.216.34",),
    ) == "https://rdap.example.test/registry/"

    def redirect_transport(method: str, url: str, **kwargs):
        del method, kwargs
        return {
            "status": 302,
            "headers": {"Location": "https://rebind.example.test/registry/"},
            "body": b"",
            "url": url,
        }

    http = HttpAdapter(transport=redirect_transport)
    with pytest.raises(CapabilityArgumentError, match="public addresses"):
        recon_pack._rdap_json(
            http,
            "https://registry.example.test/registry/",
            timeout=2,
            resolver=lambda host, _port: (
                ("127.0.0.1",)
                if host == "rebind.example.test"
                else ("93.184.216.34",)
            ),
        )


def test_recon_and_osint_capabilities_run_through_same_agent_kernel(
    tmp_path: Path,
) -> None:
    workspace, _registry, runtime = _runtime(tmp_path)
    registry_path = workspace / ".netsec" / "source-registry.json"
    registry_path.parent.mkdir()
    registry_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.osint_source_registry/1",
                "sources": [
                    {
                        "domain": "example.test",
                        "organization": "Example Official",
                        "source_type": "official",
                        "reputation": 0.9,
                        "vetted": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    recon_result, recon_ledger = run_agent_path(
        runtime=runtime,
        task=_task("recon-intel"),
        capability_id="recon.rdap.lookup",
        arguments={"target": "app.example.test"},
        run_id="agent-recon",
    )
    osint_result, osint_ledger = run_agent_path(
        runtime=runtime,
        task=_task("osint-registry", target=""),
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "example.test"},
        run_id="agent-osint",
    )

    assert recon_result.status == RunStatus.SUCCEEDED
    assert recon_result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert len(recon_ledger.evidence_records()) >= 1
    assert osint_result.status == RunStatus.SUCCEEDED
    assert len(osint_ledger.evidence_records()) >= 1


def test_osint_source_registry_matches_boundaries_and_keeps_unknown_truthful(tmp_path: Path) -> None:
    workspace, _registry, runtime = _runtime(tmp_path)
    registry_path = workspace / ".netsec" / "source-registry.json"
    registry_path.parent.mkdir()
    registry_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.osint_source_registry/1",
                "sources": [
                    {
                        "domain": "example.test",
                        "organization": "Example Official",
                        "source_type": "official",
                        "reputation": 0.95,
                        "vetted": True,
                        "categories": ["vendor"],
                    },
                    {
                        "domain": "*.docs.example.test",
                        "organization": "Example Docs",
                        "source_type": "research",
                        "reputation": 0.7,
                        "vetted": True,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    task = _task("osint-registry", target="")

    matched = runtime.execute(
        run_id="run-osint",
        step=0,
        task=task,
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "https://news.docs.example.test/page"},
    )
    confusion = runtime.execute(
        run_id="run-osint",
        step=1,
        task=task,
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "https://docs.example.test.evil.test/page"},
    )
    apex = runtime.execute(
        run_id="run-osint",
        step=2,
        task=task,
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "https://docs.example.test/page"},
    )

    assert matched.status == "ok"
    assert matched.payload["matches"][0]["match_kind"] == "wildcard_suffix"
    assert matched.payload["matches"][0]["organization"] == "Example Docs"
    assert confusion.status == "unknown"
    assert confusion.payload["matches"] == []
    assert apex.status == "unknown"
    assert apex.payload["matches"] == []
    normalized = normalize_observation(matched, project_id="project-v46")
    assert normalized.unclassified is False
    assert normalized.coverage[0].surface == "osint_source_registry"
    assert normalized.coverage[0].state == "observed"
    assert normalized.signals[0].signal_type == "osint_source_registry_match"

    missing = runtime.execute(
        run_id="run-osint",
        step=3,
        task=task,
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "example.test", "path": "missing.json"},
    )
    missing_normalized = normalize_observation(missing, project_id="project-v46")
    assert missing.status == "unknown"
    assert missing_normalized.coverage[0].state == "unavailable"

    registry_path.write_text("{not-json", encoding="utf-8")
    invalid = runtime.execute(
        run_id="run-osint",
        step=4,
        task=task,
        capability_id="osint.source.registry.lookup",
        arguments={"subject": "example.test"},
    )
    assert invalid.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_recon_results_persist_as_project_assets_and_relations_across_runs(tmp_path: Path) -> None:
    _workspace, _registry, runtime = _runtime(tmp_path)
    first = runtime.execute(
        run_id="run-a",
        step=0,
        task=_task("recon-intel"),
        capability_id="recon.rdap.lookup",
        arguments={"target": "app.example.test"},
    )
    second = runtime.execute(
        run_id="run-b",
        step=0,
        task=_task("recon-intel", target="asn:AS64500"),
        capability_id="recon.asn.inspect",
        arguments={"target": "asn:AS64500"},
    )

    db_path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(db_path)
    runtime_store = RuntimeV3SQLiteStore(db_path)
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-v46",
        project_id="project-v46",
        title="V4.6 recon",
        allowed_roots=("app.example.test", "192.0.2.0/24"),
        risk_mode=ProjectRiskMode.MANUAL_REVIEW,
    )
    inventory = ResourceInventory(
        capability_packs=("recon-intel",),
        environment_profiles=("kali-full",),
        default_capability_packs=("recon-intel",),
        default_environment_profile="kali-full",
    )
    _project, config = product_store.create_project(
        "project-v46",
        scope,
        owner_user_id=None,
        resource_policy=default_project_resource_policy(inventory),
    )
    for run_id, observation in (("run-a", first), ("run-b", second)):
        task = TaskSpec(
            task_id=f"task-{run_id}",
            objective="Persist V4.6 registry observations.",
            metadata={
                "project_id": "project-v46",
                "config_snapshot_id": config.config_snapshot_id,
                "scope_snapshot_id": config.scope_snapshot.snapshot_id,
            },
        )
        runtime_store.create_run(run_id, task)
        runtime_store.append_event(
            run_id,
            RunEventType.OBSERVATION_RECORDED,
            {"observation": observation.model_dump(mode="json")},
            idempotency_key=f"obs-{run_id}",
        )
    read_model = build_project_read_model(
        "project-v46",
        config,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert read_model.run_count == 2
    assert ("domain", "app.example.test") in {
        (item.asset_type, item.value) for item in read_model.assets
    }
    assert ("asn", "AS64500") in {
        (item.asset_type, item.value) for item in read_model.assets
    }
    capability_results = build_project_capability_results(
        "project-v46",
        runtime_store=runtime_store,
        product_store=product_store,
    )
    relation_projection = build_project_relation_projection(
        "project-v46",
        capability_results,
    )
    relation_types = {item.relation_type for item in relation_projection.relations}
    assert {"name_server_for", "announces"} <= relation_types
    runtime_store.close()
