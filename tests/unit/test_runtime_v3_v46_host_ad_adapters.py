from __future__ import annotations

import importlib.machinery
import json
import socket
import struct
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

import agent.tools.host_ad_protocol_pack as protocol_pack  # noqa: E402
from agent.runtime import (  # noqa: E402
    AdapterRegistry,
    AgentKernel,
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_adapters import load_adapter_registry  # noqa: E402
from netsec_control_plane.runtime_v3_capability_results import normalize_observation  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
)
from tests.unit.runtime_v3_v46_support import run_agent_path  # noqa: E402

def _runtime(tmp_path: Path, scope_targets: tuple[str, ...]) -> ToolRuntime:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    registry = build_domain_pack_registry(workspace=workspace)
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave-a-host-ad",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(scope_targets),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )


def _der_tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        length = bytes([len(value)])
    else:
        payload = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(payload)]) + payload
    return bytes([tag]) + length + value


def _der_int(value: int) -> bytes:
    payload = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if payload[0] & 0x80:
        payload = b"\x00" + payload
    return _der_tlv(0x02, payload)


def _serve_once(responder):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def run() -> None:
        try:
            connection, _ = listener.accept()
            with connection:
                responder(connection)
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread


def _smb_negotiate_response() -> bytes:
    body = bytearray(64)
    struct.pack_into("<H", body, 0, 65)
    struct.pack_into("<H", body, 2, 0x0003)
    struct.pack_into("<H", body, 4, 0x0311)
    body[8:24] = bytes(range(16))
    struct.pack_into("<I", body, 24, 0x0000007F)
    struct.pack_into(
        "<III",
        body,
        28,
        8 * 1024 * 1024,
        8 * 1024 * 1024,
        8 * 1024 * 1024,
    )
    body[40:48] = (116444736000000000 + 1_000_000).to_bytes(8, "little")
    header = b"\xfeSMB" + struct.pack(
        "<HHIHHIIQIIQ16s",
        64,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        b"\x00" * 16,
    )
    response = header + bytes(body)
    return b"\x00" + len(response).to_bytes(3, "big") + response


def _smb_responder(connection: socket.socket) -> None:
    assert connection.recv(8192).startswith(b"\x00")
    connection.sendall(_smb_negotiate_response())


def test_smb_negotiate_probe_parses_real_protocol_response(tmp_path: Path) -> None:
    port, thread = _serve_once(_smb_responder)
    target = f"127.0.0.1:{port}"
    runtime = _runtime(tmp_path, (target,))
    task = TaskSpec(
        task_id="task-smb",
        objective="Inspect authorized SMB negotiation.",
        target=target,
        capability_packs=("host-ad-protocols",),
    )
    observation = runtime.execute(
        run_id="run-smb",
        step=0,
        task=task,
        capability_id="ad.smb.negotiate.inspect",
        arguments={"target": target, "timeout": 30},
    )
    thread.join(timeout=35)

    assert observation.status == "ok", observation.model_dump(mode="json")
    assert observation.payload["dialect"] == "SMB 3.1.1"
    assert observation.payload["signing_enabled"] is True
    assert observation.payload["signing_required"] is True
    normalized = normalize_observation(observation, project_id="project-v46")
    assert normalized.unclassified is False
    assert normalized.coverage[0].surface == "smb"
    assert normalized.signals[0].signal_type == "smb_negotiate"


def test_host_ad_capability_runs_through_same_agent_kernel(tmp_path: Path) -> None:
    port, thread = _serve_once(_smb_responder)
    target = f"127.0.0.1:{port}"
    runtime = _runtime(tmp_path, (target,))
    result, ledger = run_agent_path(
        runtime=runtime,
        task=TaskSpec(
            task_id="agent-smb",
            objective="Inspect SMB negotiation.",
            target=target,
            capability_packs=("host-ad-protocols",),
        ),
        capability_id="ad.smb.negotiate.inspect",
        arguments={"target": target, "timeout": 30},
        run_id="agent-smb",
    )
    thread.join(timeout=35)
    assert result.status == RunStatus.SUCCEEDED, result
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert len(ledger.evidence_records()) >= 1


def test_kerberos_preflight_classifies_preauth_required_and_asrep_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error_sequence = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_int(5))
        + _der_tlv(0xA1, _der_int(30))
        + _der_tlv(0xA6, _der_int(25)),
    )
    error_packet = _der_tlv(0x7E, error_sequence)

    def kdc_responder(packet: bytes):
        def responder(connection: socket.socket) -> None:
            header = connection.recv(4)
            length = int.from_bytes(header, "big")
            _ = connection.recv(length)
            connection.sendall(len(packet).to_bytes(4, "big") + packet)

        return responder

    monkeypatch.setattr(
        protocol_pack.os,
        "urandom",
        lambda size: b"\x12\x34\x56\x78"[:size],
    )
    port, thread = _serve_once(kdc_responder(error_packet))
    target = f"127.0.0.1:{port}"
    runtime = _runtime(tmp_path, (target,))
    task = TaskSpec(
        task_id="task-krb",
        objective="Probe authorized Kerberos pre-authentication posture.",
        target=target,
        capability_packs=("host-ad-protocols",),
    )
    observation = runtime.execute(
        run_id="run-krb",
        step=0,
        task=task,
        capability_id="ad.kerberos.preflight.inspect",
        arguments={
            "target": target,
            "realm": "EXAMPLE.TEST",
            "principal": "alice@EXAMPLE.TEST",
            "timeout": 10,
        },
    )
    thread.join(timeout=15)
    assert observation.status == "ok"
    assert observation.payload["preauth_required"] is True
    assert observation.payload["classification"] == "preauth_required"
    assert observation.payload["asrep_candidate"] is False
    normalized = normalize_observation(observation, project_id="project-v46")
    assert {item.asset_type for item in normalized.assets} >= {"identity", "service"}
    assert normalized.coverage[0].surface == "kerberos"
    assert normalized.signals[0].signal_type == "kerberos_preflight"

    asrep_packet = _der_tlv(0x6B, b"\x00")
    port, thread = _serve_once(kdc_responder(asrep_packet))
    target = f"127.0.0.1:{port}"
    runtime = _runtime(tmp_path / "asrep", (target,))
    observation = runtime.execute(
        run_id="run-krb-asrep",
        step=0,
        task=task.model_copy(update={"target": target}),
        capability_id="ad.kerberos.preflight.inspect",
        arguments={
            "target": target,
            "realm": "EXAMPLE.TEST",
            "principal": "alice",
            "timeout": 10,
        },
    )
    thread.join(timeout=15)
    assert observation.status == "ok"
    assert observation.payload["asrep_candidate"] is True
    assert observation.payload["preauth_required"] is False


def test_winrm_identify_parses_unauthenticated_soap_response(tmp_path: Path) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            assert self.path == "/wsman"
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length)
            assert b"Identify" in body
            response = (
                b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                b'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">'
                b"<s:Body><wsmid:IdentifyResponse>"
                b"<wsmid:ProtocolVersion>2.0</wsmid:ProtocolVersion>"
                b"<wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>"
                b"<wsmid:ProductVersion>OS: 10.0.0 SP: 0.0 Stack: 3.0</wsmid:ProductVersion>"
                b"</wsmid:IdentifyResponse></s:Body></s:Envelope>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/soap+xml")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, _format, *args):
            del args

    server_ready = threading.Event()

    class ReadyHTTPServer(ThreadingHTTPServer):
        def service_actions(self) -> None:
            server_ready.set()

    server = ReadyHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    assert server_ready.wait(timeout=5), "test evaluator HTTP server did not become ready"
    port = server.server_port
    try:
        target = f"127.0.0.1:{port}"
        runtime = _runtime(tmp_path, (target,))
        task = TaskSpec(
            task_id="task-winrm",
            objective="Identify authorized WinRM endpoint.",
            target=target,
            capability_packs=("host-ad-protocols",),
        )
        observation = runtime.execute(
            run_id="run-winrm",
            step=0,
            task=task,
            capability_id="ad.winrm.identify",
            arguments={"target": target, "timeout": 10},
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=15)
    assert observation.status == "ok"
    assert observation.payload["protocol_version"] == "2.0"
    assert observation.payload["product_vendor"] == "Microsoft Corporation"
    normalized = normalize_observation(observation, project_id="project-v46")
    assert normalized.coverage[0].surface == "winrm"


def test_ldap_query_redacts_sensitive_attributes_and_limits_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class FakeServer:
        def __init__(self, host, **kwargs):
            captured["server"] = (host, kwargs)

    class FakeConnection:
        def __init__(self, server, **kwargs):
            self.server = server
            captured["connection"] = kwargs
            self.result = {"result": 0, "description": "success"}
            self.response = [
                {
                    "type": "searchResEntry",
                    "dn": "CN=alice,OU=Users,DC=example,DC=test",
                    "attributes": {
                        "sAMAccountName": ["alice"],
                        "userPrincipalName": ["alice@example.test"],
                        "servicePrincipalName": ["HTTP/app.example.test"],
                        "userPassword": [b"directory-secret"],
                        "userAccountControl": ["512"],
                    },
                }
            ]

        def open(self):
            return True

        def bind(self):
            return True

        def search(self, **kwargs):
            captured["search"] = kwargs
            return True

        def unbind(self):
            captured["unbound"] = True

        def close(self):
            captured["closed"] = True

    class FakeLdap3:
        Server = FakeServer
        Connection = FakeConnection
        NONE = "NONE"
        BASE = "BASE"
        LEVEL = "LEVEL"
        SUBTREE = "SUBTREE"
        ALL_ATTRIBUTES = "*"

    monkeypatch.setenv("NETSEC_CRED_LDAP_TEST", "bind-secret")
    result = protocol_pack._ldap_query_with_module(
        FakeLdap3,
        {
            "base_dn": "DC=example,DC=test",
            "query": "(objectClass=user)",
            "bind_dn": "CN=binder,DC=example,DC=test",
            "credential_env": "NETSEC_CRED_LDAP_TEST",
            "attributes": ["sAMAccountName", "userPrincipalName", "servicePrincipalName", "userPassword"],
            "size_limit": 10,
        },
        host="ldap.example.test",
        port=389,
        use_ssl=False,
        timeout=3,
    )
    assert result["status"] == "ok"
    assert result["payload"]["entry_count"] == 1
    assert result["payload"]["entries"][0]["attributes"]["userPassword"] == "[REDACTED]"
    assert "directory-secret" not in str(result)
    assert "bind-secret" not in str(result)
    assert captured["unbound"] is True
    assert captured["closed"] is True
    normalized = normalize_observation(
        Observation(
            observation_id="obs-ldap",
            run_id="run-ldap",
            step=0,
            kind=result["kind"],
            source_capability="ad.ldap.query",
            summary=result["summary"],
            target="ldap://ldap.example.test:389",
            payload=result["payload"],
        ),
        project_id="project-v46",
    )
    assert normalized.unclassified is False
    assert {item.asset_type for item in normalized.assets} >= {"identity", "service"}
    assert normalized.coverage[0].surface == "ad_ldap"
    assert "directory-secret" not in str(normalized.model_dump(mode="json"))

    fake_module = types.ModuleType("ldap3")
    fake_module.__spec__ = importlib.machinery.ModuleSpec("ldap3", loader=None)
    for name in ("Server", "Connection", "NONE", "BASE", "LEVEL", "SUBTREE", "ALL_ATTRIBUTES"):
        setattr(fake_module, name, getattr(FakeLdap3, name))
    monkeypatch.setitem(sys.modules, "ldap3", fake_module)
    runtime = _runtime(tmp_path, ("ldap.example.test:389",))
    task = TaskSpec(
        task_id="task-ldap",
        objective="Query authorized directory.",
        target="ldap.example.test:389",
        capability_packs=("host-ad-protocols",),
    )
    observation = runtime.execute(
        run_id="run-ldap",
        step=0,
        task=task,
        capability_id="ad.ldap.query",
        arguments={
            "target": "ldap.example.test:389",
            "base_dn": "DC=example,DC=test",
            "query": "(objectClass=user)",
            "bind_dn": "CN=binder,DC=example,DC=test",
            "credential_env": "NETSEC_CRED_LDAP_TEST",
            "attributes": ["sAMAccountName", "userPassword"],
        },
    )
    assert observation.status == "ok"
    assert observation.payload["entries"][0]["attributes"]["userPassword"] == "[REDACTED]"
    assert "bind-secret" not in str(observation.model_dump(mode="json"))

    with pytest.raises(Exception, match="NETSEC_CRED_"):
        protocol_pack._ldap_query_with_module(
            FakeLdap3,
            {
                "base_dn": "DC=example,DC=test",
                "query": "(objectClass=user)",
                "bind_dn": "CN=binder,DC=example,DC=test",
                "credential_env": "PATH",
            },
            host="ldap.example.test",
            port=389,
            use_ssl=False,
            timeout=3,
        )


def test_declarative_ctf_adapter_loads_from_config_and_official_endpoint_is_authoritative(
    tmp_path: Path,
) -> None:
    calls: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            calls.append(payload)
            accepted = payload.get("solution") == "flag{accepted}"
            response = json.dumps(
                {
                    "status": "accepted" if accepted else "rejected",
                    "submission_id": "sub-ctf",
                    "score": 1.0 if accepted else 0.0,
                    "message": "official verdict",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, _format, *args):
            del args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        config = tmp_path / "v46-ctf-adapter.yaml"
        config.write_text(
            "\n".join(
                [
                    "schema_version: netsec.runtime_v3_adapters/1",
                    "adapters:",
                    "  - adapter_id: ctf-http-fixture",
                    "    task_type: ctf",
                    "    objective: Solve the official CTF fixture.",
                    "    target: https://target.example.test",
                    "    outcome_contract:",
                    "      outcome_id: outcome-ctf-fixture",
                    "      kind: ctf",
                    "      evaluator_required: true",
                    "    evaluator:",
                    "      evaluator_id: ctf-fixture-official",
                    "      submission:",
                    f"        url: {base}/submit",
                    "        method: POST",
                    "        body_template:",
                    '          solution: "{{solution}}"',
                    '          task_id: "{{task_id}}"',
                    "      response:",
                    "        status_path: status",
                    "        accepted_values: [accepted]",
                    "        pending_values: [pending]",
                    "        rejected_values: [rejected]",
                    "        message_path: message",
                    "        submission_id_path: submission_id",
                    "        score_path: score",
                    "      scope_targets:",
                    f"        - {base}",
                    "    termination:",
                    "      mode: evaluator",
                ]
            ),
            encoding="utf-8",
        )
        registry = load_adapter_registry(config)
        assert isinstance(registry, AdapterRegistry)
        assert registry.spec("ctf-http-fixture").evaluator is not None
        task = registry.compile("ctf-http-fixture", task_id="task-ctf")

        class OneActionModel:
            def __init__(self, solution: str) -> None:
                self.actions = [
                    AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution=solution)
                ]

            def decide(self, context, capabilities):
                del context, capabilities
                return self.actions.pop(0)

        accepted = AgentKernel(
            model=OneActionModel("flag{accepted}"),
            tools=None,  # type: ignore[arg-type]
            capabilities=(),
            evaluator=registry.evaluator("ctf-http-fixture"),
            max_steps=1,
        ).run(task, run_id="run-ctf-accepted")
        rejected = AgentKernel(
            model=OneActionModel("flag{wrong}"),
            tools=None,  # type: ignore[arg-type]
            capabilities=(),
            evaluator=registry.evaluator("ctf-http-fixture"),
            max_steps=1,
        ).run(task, run_id="run-ctf-rejected")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    assert accepted.status == RunStatus.SUCCEEDED, (
        f"accepted submission did not settle as success: "
        f"status={accepted.status} reason={accepted.reason}"
    )
    assert accepted.reason == TerminationReason.EVALUATOR_ACCEPTED
    assert rejected.status == RunStatus.PARTIAL
    assert rejected.status != RunStatus.SUCCEEDED
    assert len(calls) == 2
