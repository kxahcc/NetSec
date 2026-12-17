from __future__ import annotations

import json
import sqlite3
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_control_plane.runtime_v3_verification import (  # noqa: E402
    ModelBackedOutcomeVerifier,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    JudgeDecision,
    RunStatus,
    TaskSpec,
    TerminationReason,
)


class _EvidencePathModel:
    def __init__(self, capability_id: str, arguments: dict[str, Any]) -> None:
        self.capability_id = capability_id
        self.arguments = arguments
        self.phase = 0
        self.model_visible = False
        self.evidence_visible = False

    def decide(self, context, capabilities) -> AgentAction:
        self.model_visible = any(
            item.capability_id == self.capability_id for item in capabilities
        )
        if self.phase == 0:
            self.phase = 1
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id=self.capability_id,
                arguments=self.arguments,
            )
        if self.phase == 1:
            self.evidence_visible = bool(
                context.latest_observations[-1]["has_evidence"]
            )
            self.phase = 2
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="The capability result is visible with captured evidence.",
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="capability evidence captured")


class _AcceptedJudge:
    last_usage: dict[str, object] = {}

    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="the capability observation supports the fixture claim",
            evidence_refs=claim.evidence_refs,
            judge_id="capability-depth-agent-path",
        )


class _AcceptedObjectiveProvider:
    def chat(self, messages, **kwargs):
        del messages, kwargs

        class Result:
            message = {
                "content": '{"status":"accepted","reason":"capability evidence captured"}'
            }

        return Result()


def _build_case(case_id: str, workspace: Path) -> dict[str, Any]:
    if case_id == "graphql":
        return {"data": "type Query { ping: String }"}
    if case_id == "source":
        (workspace / "sample.py").write_text(
            "def entry():\n    from .helper import sink\n    return sink(1)\n",
            encoding="utf-8",
        )
        (workspace / "helper.py").write_text(
            "def sink(value):\n    return value\n",
            encoding="utf-8",
        )
        return {"path": "."}
    if case_id == "binary":
        (workspace / "sample.exe").write_bytes(b"MZ" + b"\x00" * 128)
        return {"path": "sample.exe"}
    if case_id == "sqlite":
        database = workspace / "history.sqlite"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY)")
        connection.execute("INSERT INTO events VALUES (1)")
        connection.commit()
        connection.close()
        return {"path": "history.sqlite"}
    if case_id == "rsa":
        return {"n": 53 * 61, "e": 17}
    if case_id == "terraform":
        return {"data": json.dumps({"version": 4, "resources": []})}
    if case_id == "repair":
        (workspace / "package.json").write_text(
            '{"name":"fixture","scripts":{"test":"node test.js"}}',
            encoding="utf-8",
        )
        (workspace / "tests").mkdir()
        (workspace / "tests" / "app.test.js").write_text(
            "test('app', () => {});\n",
            encoding="utf-8",
        )
        return {"path": "."}
    if case_id == "ldif":
        return {
            "data": (
                "dn: CN=fixture,DC=test\n"
                "objectClass: person\n"
                "sAMAccountName: fixture\n"
            )
        }
    if case_id == "lock":
        (workspace / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "fixture"},
                        "node_modules/alpha": {"version": "1.2.3"},
                    },
                }
            ),
            encoding="utf-8",
        )
        return {"path": "package-lock.json"}
    if case_id == "sbom":
        return {
            "data": json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "components": [
                        {
                            "type": "library",
                            "name": "openssl",
                            "version": "3.0.1",
                            "purl": "pkg:generic/openssl@3.0.1",
                        }
                    ],
                }
            )
        }
    if case_id == "dockerfile":
        return {
            "data": "FROM alpine:3.20\nUSER 10001\nCMD [\"true\"]\n",
        }
    if case_id == "compose":
        (workspace / "compose.yaml").write_text(
            "services:\n  app:\n    image: alpine:3.20\n    read_only: true\n    user: '10001'\n",
            encoding="utf-8",
        )
        return {"path": "compose.yaml"}
    if case_id == "apk":
        apk = workspace / "fixture.apk"
        manifest = (
            '<manifest package="com.example.product" '
            'xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application><activity android:name=".Main" android:exported="true"/>'
            '</application></manifest>'
        )
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("AndroidManifest.xml", manifest)
            archive.writestr("classes.dex", b"dex\n035\x00fixture")
        return {"path": "fixture.apk"}
    if case_id == "disk":
        image = bytearray(1024 * 1024)
        superblock = 1024
        struct.pack_into("<H", image, superblock + 56, 0xEF53)
        struct.pack_into("<I", image, superblock + 24, 2)
        struct.pack_into("<I", image, superblock + 96, 0x40)
        image[superblock + 120 : superblock + 125] = b"ROOT"
        (workspace / "disk.img").write_bytes(image)
        return {"path": "disk.img"}
    if case_id == "openapi_diff":
        baseline = {
            "openapi": "3.0.3",
            "paths": {"/users": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        candidate = {
            "openapi": "3.0.3",
            "paths": {"/users": {"get": {"responses": {"200": {"description": "ok"}}}}, "/orders": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        (workspace / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        (workspace / "candidate.json").write_text(json.dumps(candidate), encoding="utf-8")
        return {"baseline_path": "baseline.json", "candidate_path": "candidate.json"}
    if case_id == "asyncapi":
        return {
            "data": json.dumps(
                {
                    "asyncapi": "2.6.0",
                    "channels": {"events": {"subscribe": {"message": {"name": "Event"}}}},
                }
            )
        }
    if case_id == "proto":
        return {
            "data": "syntax='proto3'; package demo.v1; message Req { string id=1; } service Demo { rpc Get(Req) returns (Req); }"
        }
    if case_id == "browser":
        database = workspace / "History"
        connection = sqlite3.connect(database)
        connection.executescript(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);"
        )
        connection.execute("INSERT INTO urls VALUES (1, 'https://example.test/', 'Example', 1, 13300000000000000)")
        connection.execute("INSERT INTO visits VALUES (1, 1, 13300000000000000)")
        connection.commit()
        connection.close()
        return {"path": "History"}
    if case_id == "host":
        (workspace / "etc" / "ssh").mkdir(parents=True)
        (workspace / "etc" / "ssh" / "sshd_config").write_text(
            "PasswordAuthentication no\nPermitRootLogin no\n", encoding="utf-8"
        )
        return {"path": "."}
    if case_id == "core":
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
        header = ident + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)
        (workspace / "core.bin").write_bytes(header)
        return {"path": "core.bin"}
    if case_id == "nmap":
        (workspace / "scan.xml").write_text(
            '<nmaprun scanner="nmap" version="7.94">'
            '<host><status state="up" /><address addr="10.0.0.2" addrtype="ipv4" /></host>'
            '</nmaprun>',
            encoding="utf-8",
        )
        return {"path": "scan.xml"}
    if case_id == "sarif":
        return {"data": json.dumps({"version": "2.1.0", "runs": []})}
    if case_id == "osv":
        return {
            "data": json.dumps(
                {"vulns": [{"schema_version": "1.6.0", "id": "OSV-2026-1"}]}
            )
        }
    if case_id == "volatility":
        return {"data": json.dumps([{"PID": 1, "ImageFileName": "System"}])}
    if case_id == "registry":
        return {
            "data": (
                "Windows Registry Editor Version 5.00\r\n\r\n"
                "[HKEY_CURRENT_USER\\Software\\Fixture]\r\n"
                "\"Value\"=\"ok\"\r\n"
            )
        }
    if case_id == "junit":
        return {
            "data": '<testsuite name="fixture"><testcase name="ok" /></testsuite>'
        }
    raise AssertionError(f"unknown capability depth case: {case_id}")


@pytest.mark.parametrize(
    ("case_id", "pack", "capability_id", "task_type"),
    [
        ("graphql", "api-graphql", "api.graphql.inspect", "api"),
        ("source", "whitebox-sourcegraph", "discovery.source.graph", "whitebox"),
        ("binary", "binary-formats", "binary.pe.inspect", "reverse"),
        ("sqlite", "forensics-sqlite", "forensics.sqlite.inspect", "forensics"),
        ("rsa", "crypto-rsa", "crypto.rsa.inspect", "cryptography"),
        ("terraform", "cloud-iac", "cloud.terraform.inspect", "cloud"),
        ("repair", "repair-projectgraph", "repair.project.inspect", "repair"),
        ("ldif", "host-ad-ldif", "ad.ldap.ldif.inspect", "host"),
        ("lock", "supply-chain", "supply_chain.lock.inspect", "vulnerability_discovery"),
        ("sbom", "supply-chain", "supply_chain.sbom.inspect", "vulnerability_discovery"),
        ("dockerfile", "container-config", "container.dockerfile.inspect", "cloud"),
        ("compose", "container-config", "container.compose.inspect", "cloud"),
        ("apk", "mobile-apk", "mobile.apk.inspect", "reverse"),
        ("disk", "forensics-disk", "forensics.disk.layout.inspect", "forensics"),
        ("openapi_diff", "api-contract", "api.openapi.diff", "api"),
        ("asyncapi", "api-contract", "api.asyncapi.inspect", "api"),
        ("proto", "api-contract", "api.grpc.proto.inspect", "api"),
        ("browser", "forensics-browser", "forensics.browser.history.inspect", "forensics"),
        ("host", "host-baseline", "host.linux.config.inspect", "host"),
        ("core", "pwn-core", "pwn.core.inspect", "pwn"),
        ("nmap", "recon-results", "recon.nmap.xml.inspect", "recon"),
        ("sarif", "vuln-reports", "vuln.sarif.inspect", "vulnerability_discovery"),
        ("osv", "vuln-reports", "supply_chain.osv.inspect", "vulnerability_discovery"),
        ("volatility", "forensics-artifacts", "forensics.volatility.inspect", "forensics"),
        ("registry", "forensics-artifacts", "forensics.registry.reg.inspect", "forensics"),
        ("junit", "repair-evidence", "repair.junit.inspect", "repair"),
    ],
)
def test_capability_depth_reaches_model_evidence_and_terminal_path(
    tmp_path: Path,
    case_id: str,
    pack: str,
    capability_id: str,
    task_type: str,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    arguments = _build_case(case_id, workspace)
    registry = build_domain_pack_registry(
        workspace=workspace,
        allowed_pack_ids=(pack,),
    )
    task = TaskSpec(
        task_id=f"task-capability-depth-{case_id}",
        objective=f"Exercise the {pack} capability through the product path.",
        task_type=task_type,
        target="local://capability-depth",
        capability_packs=(pack,),
    )
    capability = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == capability_id
    )
    model = _EvidencePathModel(capability_id, arguments)
    ledger = EvidenceLedger()
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="capability-depth-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=workspace,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    try:
        outcome = manager.run_sync(
            RuntimeV3RunRequest(
                objective=task.objective,
                target=task.target,
                task_type=task_type,
                capability_packs=(pack,),
                scope_targets=(),
            ),
            run_id=f"capability-depth-{case_id}",
            bundle_factory=lambda _task, _request: RuntimeV3ExecutionBundle(
                model=model,
                tools=ToolRuntimeAdapter(runtime),
                capabilities=(capability,),
                verifier=ModelBackedOutcomeVerifier(
                    ledger,
                    _AcceptedObjectiveProvider(),
                    model_identity="capability-depth-verifier",
                ),
                judge=_AcceptedJudge(),
                evidence_ledger=ledger,
                approval_gate=runtime.approvals,
            ),
        )
    finally:
        store.close()

    assert model.model_visible is True
    assert model.evidence_visible is True
    assert outcome.status == RunStatus.SUCCEEDED, outcome
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count >= 1
    assert outcome.report_status == "final"
