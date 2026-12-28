from __future__ import annotations

import importlib.util
import sys
import threading
import time
from concurrent import futures
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

import agent.tools.crypto_analysis_pack as crypto_pack  # noqa: E402
from agent.kernel.errors import ToolTimeoutError  # noqa: E402
from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from agent.runtime.capabilities import CapabilityRegistry  # noqa: E402
from netsec_control_plane.runtime_v3_capability_results import normalize_observation  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunStatus,
    TaskSpec,
    TerminationReason,
)
from tests.unit.runtime_v3_v46_support import run_agent_path  # noqa: E402


def _runtime(tmp_path: Path, scope_targets: tuple[str, ...]) -> ToolRuntime:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    registry = build_domain_pack_registry(workspace=workspace)
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave-a-transport",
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


@pytest.fixture()
def websocket_endpoint():
    from websockets.exceptions import ConnectionClosed
    from websockets.sync.client import connect
    from websockets.sync.server import serve

    def handler(connection):
        try:
            connection.send("welcome")
            connection.send("password=supersecret access_token=hidden")
            connection.send(b"\x00\x01binary")
        except ConnectionClosed:
            return

    server = serve(handler, "127.0.0.1", 0)
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with connect(f"ws://127.0.0.1:{port}/ready", open_timeout=5) as probe:
            assert probe.recv(timeout=5) == "welcome"
        yield port
    finally:
        server.shutdown()
        thread.join(timeout=3)


@pytest.fixture()
def websocket_echo_endpoint():
    from websockets.exceptions import ConnectionClosed
    from websockets.sync.client import connect
    from websockets.sync.server import serve

    def handler(connection):
        connection.send("ready")
        try:
            while True:
                message = connection.recv()
                connection.send(f"echo:{message}")
        except ConnectionClosed:
            return

    server = serve(handler, "127.0.0.1", 0)
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with connect(f"ws://127.0.0.1:{port}/ready", open_timeout=5) as probe:
            assert probe.recv(timeout=5) == "ready"
        yield port
    finally:
        server.shutdown()
        thread.join(timeout=3)


@pytest.fixture()
def grpc_endpoint():
    grpc = pytest.importorskip("grpc")

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))

    def health_check(request, context):
        del context
        assert request == b"\x0a\x0bbilling-api"
        return b"\x08\x01"

    method = grpc.unary_unary_rpc_method_handler(
        health_check,
        request_deserializer=lambda value: value,
        response_serializer=lambda value: value,
    )
    server.add_generic_rpc_handlers(
        (grpc.method_handlers_generic_handler("grpc.health.v1.Health", {"Check": method}),)
    )
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        yield port
    finally:
        server.stop(0).wait()


def test_websocket_receive_is_live_bounded_and_redacted(tmp_path: Path, websocket_endpoint: int) -> None:
    url = f"ws://127.0.0.1:{websocket_endpoint}/stream"
    runtime = _runtime(tmp_path, (url,))
    task = TaskSpec(
        task_id="task-ws",
        objective="Capture bounded WebSocket server frames.",
        target=url,
        capability_packs=("api-transports",),
    )
    observation = runtime.execute(
        run_id="run-ws",
        step=0,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"url": url, "max_messages": 3, "timeout": 10},
    )

    assert observation.status == "ok", observation.model_dump(mode="json")
    assert observation.kind == "api_websocket_transcript"
    assert observation.payload["frame_count"] == 3
    assert observation.payload["frames"][0]["text"] == "welcome"
    assert "supersecret" not in observation.payload["frames"][1]["text"]
    assert "[REDACTED]" in observation.payload["frames"][1]["text"]
    assert observation.payload["frames"][2]["type"] == "binary"
    assert "base64" in observation.payload["frames"][2]

    normalized = normalize_observation(observation, project_id="project-v46")
    assert normalized.unclassified is False
    assert {item.surface for item in normalized.coverage} == {"websocket"}
    assert normalized.signals[0].signal_type == "websocket_transport"
    assert "supersecret" not in str(normalized.model_dump(mode="json"))

    denied = runtime.execute(
        run_id="run-ws-denied",
        step=0,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"url": f"ws://127.0.0.1:{websocket_endpoint + 1}/outside"},
    )
    assert denied.error_code == ActionErrorCode.SCOPE_DENIED


def test_websocket_exchange_sends_messages_behind_mutation_gate(
    tmp_path: Path,
    websocket_echo_endpoint: int,
) -> None:
    url = f"ws://127.0.0.1:{websocket_echo_endpoint}/echo"
    runtime = _runtime(tmp_path, (url,))
    task = TaskSpec(
        task_id="task-ws-exchange",
        objective="Exchange a bounded WebSocket message.",
        target=url,
        capability_packs=("api-transports",),
    )
    blocked = runtime.execute(
        run_id="run-ws-exchange",
        step=0,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={"url": url, "messages": ["hello"], "timeout": 10},
    )
    assert blocked.kind == "baseline_required"
    baseline = runtime.execute(
        run_id="run-ws-exchange",
        step=1,
        task=task,
        capability_id="api.websocket.receive",
        arguments={"url": url, "max_messages": 1, "timeout": 10},
    )
    assert baseline.status == "ok"
    exchanged = runtime.execute(
        run_id="run-ws-exchange",
        step=2,
        task=task,
        capability_id="api.websocket.exchange",
        arguments={
            "url": url,
            "messages": ["hello"],
            "max_messages": 2,
            "timeout": 10,
        },
    )
    assert exchanged.status == "ok", exchanged.model_dump(mode="json")
    assert exchanged.payload["sent_count"] == 1
    assert any(frame.get("text") == "echo:hello" for frame in exchanged.payload["frames"])
    normalized = normalize_observation(exchanged, project_id="project-v46")
    assert normalized.unclassified is False
    assert normalized.coverage[0].surface == "websocket"
    assert normalized.signals[0].details["sent_count"] == 1


def test_grpc_invoke_fails_closed_without_probe_and_converts_protobuf(
    tmp_path: Path,
) -> None:
    grpc = pytest.importorskip("grpc")
    from google.protobuf import descriptor_pb2

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    health_method = grpc.unary_unary_rpc_method_handler(
        lambda request, context: b"\x08\x01",
        request_deserializer=lambda value: value,
        response_serializer=lambda value: value,
    )

    def echo(request, context):
        del context
        assert request == b"\x0a\x05hello"
        return b"\x0a\x05world"

    echo_method = grpc.unary_unary_rpc_method_handler(
        echo,
        request_deserializer=lambda value: value,
        response_serializer=lambda value: value,
    )
    server.add_generic_rpc_handlers(
        (
            grpc.method_handlers_generic_handler(
                "grpc.health.v1.Health",
                {"Check": health_method},
            ),
            grpc.method_handlers_generic_handler(
                "example.v1.Echo",
                {"Echo": echo_method},
            ),
        )
    )
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        target = f"127.0.0.1:{port}"
        runtime = _runtime(tmp_path, (target,))
        descriptor = descriptor_pb2.FileDescriptorProto(
            name="echo.proto",
            package="example.v1",
            syntax="proto3",
        )
        request_message = descriptor.message_type.add(name="EchoRequest")
        request_message.field.add(
            name="text",
            number=1,
            label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL,
            type=descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
        )
        response_message = descriptor.message_type.add(name="EchoReply")
        response_message.field.add(
            name="text",
            number=1,
            label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL,
            type=descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
        )
        service = descriptor.service.add(name="Echo")
        method = service.method.add(
            name="Echo",
            input_type=".example.v1.EchoRequest",
            output_type=".example.v1.EchoReply",
        )
        method.client_streaming = False
        method.server_streaming = False
        descriptor_set = descriptor_pb2.FileDescriptorSet(file=[descriptor])
        (tmp_path / "workspace" / "echo.pb").write_bytes(
            descriptor_set.SerializeToString()
        )
        task = TaskSpec(
            task_id="task-grpc-invoke",
            objective="Invoke the authorized unary gRPC method.",
            target=target,
            capability_packs=("api-transports",),
        )
        blocked = runtime.execute(
            run_id="run-grpc-invoke",
            step=0,
            task=task,
            capability_id="api.grpc.invoke",
            arguments={
                "target": target,
                "descriptor_path": "echo.pb",
                "method": "example.v1.Echo/Echo",
                "request": {"text": "hello"},
                "timeout": 3,
            },
        )
        assert blocked.kind == "baseline_required"
        baseline = runtime.execute(
            run_id="run-grpc-invoke",
            step=1,
            task=task,
            capability_id="api.grpc.health",
            arguments={"target": target, "timeout": 10},
        )
        assert baseline.status == "ok"
        assert "restoration_fingerprint" not in baseline.payload
        blocked_after_health = runtime.execute(
            run_id="run-grpc-invoke",
            step=2,
            task=task,
            capability_id="api.grpc.invoke",
            arguments={
                "target": target,
                "descriptor_path": "echo.pb",
                "method": "example.v1.Echo/Echo",
                "request": {"text": "hello"},
                "timeout": 3,
            },
        )
        assert blocked_after_health.kind == "baseline_required"
        invoked = runtime.registry.execute(
            run_id="run-grpc-invoke",
            step=3,
            task=task,
            environment=runtime.environment,
            capability_id="api.grpc.invoke",
            arguments={
                "target": target,
                "descriptor_path": "echo.pb",
                "method": "example.v1.Echo/Echo",
                "request": {"text": "hello"},
                "timeout": 3,
            },
        )
        assert invoked.status == "ok", invoked.model_dump(mode="json")
        assert invoked.payload["response"] == {"text": "world"}
        normalized = normalize_observation(invoked, project_id="project-v46")
        assert normalized.unclassified is False
        assert normalized.coverage[0].surface == "grpc_rpc"
        assert normalized.signals[0].signal_type == "grpc_rpc_response"
    finally:
        server.stop(0).wait()


def test_grpc_health_uses_live_transport_and_normalizes_status(
    tmp_path: Path,
    grpc_endpoint: int,
) -> None:
    target = f"127.0.0.1:{grpc_endpoint}"
    runtime = _runtime(tmp_path, (target,))
    task = TaskSpec(
        task_id="task-grpc",
        objective="Check the authorized gRPC health endpoint.",
        target=target,
        capability_packs=("api-transports",),
    )
    observation = runtime.execute(
        run_id="run-grpc",
        step=0,
        task=task,
        capability_id="api.grpc.health",
        arguments={"target": target, "service": "billing-api", "timeout": 10},
    )

    assert observation.status == "ok"
    assert observation.kind == "api_grpc_health"
    assert observation.payload["health_status"] == "SERVING"
    assert observation.payload["rpc_status"] == "OK"
    normalized = normalize_observation(observation, project_id="project-v46")
    assert normalized.unclassified is False
    assert normalized.coverage[0].surface == "grpc_health"
    assert normalized.signals[0].signal_type == "grpc_health"


def test_crypto_analysis_handlers_rank_candidates_without_leaking_material(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-crypto",
        objective="Analyze the challenge cryptography.",
        task_type="cryptography",
        capability_packs=("crypto-analysis",),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="crypto-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )

    identified = registry.execute(
        run_id="run-crypto",
        step=0,
        task=task,
        environment=environment,
        capability_id="crypto.hash.identify",
        arguments={"value": "a" * 64},
    )
    assert identified.status == "ok"
    assert identified.payload["candidates"][0]["algorithm"] == "sha256"
    assert "a" * 64 not in str(identified.payload)

    ciphertext = crypto_pack._caesar_transform(
        "this message contains enough english letters for a stable classical analysis " * 3,
        7,
    )
    classical = registry.execute(
        run_id="run-crypto",
        step=1,
        task=task,
        environment=environment,
        capability_id="crypto.classical.analyze",
        arguments={"text": ciphertext},
    )
    assert classical.status == "ok"
    assert any(
        item["method"] == "caesar" and item["key"] == "7"
        for item in classical.payload["candidates"][:5]
    )

    plaintext = (
        b"the quick brown fox jumps over the lazy dog and reads the security report carefully. "
        * 30
    )
    key = b"Key"
    xored = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(plaintext))
    xor = registry.execute(
        run_id="run-crypto",
        step=2,
        task=task,
        environment=environment,
        capability_id="crypto.xor.analyze",
        arguments={"ciphertext_hex": xored.hex(), "max_key_length": 8},
    )
    assert xor.status == "ok"
    assert xor.payload["candidates"][0]["key_ascii"] == "Key"

    normalized = normalize_observation(xor, project_id="project-v46")
    assert normalized.unclassified is False
    dumped = str(normalized.model_dump(mode="json"))
    assert "Key" not in dumped
    assert "quick brown fox" not in dumped
    assert normalized.signals[0].signal_type == "crypto_xor_candidates"


def test_api_and_crypto_capabilities_run_through_same_agent_kernel(
    tmp_path: Path,
    websocket_endpoint: int,
    grpc_endpoint: int,
) -> None:
    ws_url = f"ws://127.0.0.1:{websocket_endpoint}/stream"
    grpc_target = f"127.0.0.1:{grpc_endpoint}"
    runtime = _runtime(tmp_path, (ws_url, grpc_target))

    websocket_result, websocket_ledger = run_agent_path(
        runtime=runtime,
        task=TaskSpec(
            task_id="agent-ws",
            objective="Capture WebSocket frames.",
            target=ws_url,
            capability_packs=("api-transports",),
        ),
        capability_id="api.websocket.receive",
        arguments={"url": ws_url, "max_messages": 1, "timeout": 10},
        run_id="agent-ws",
    )
    grpc_result, grpc_ledger = run_agent_path(
        runtime=runtime,
        task=TaskSpec(
            task_id="agent-grpc",
            objective="Check gRPC health.",
            target=grpc_target,
            capability_packs=("api-transports",),
        ),
        capability_id="api.grpc.health",
        arguments={"target": grpc_target, "timeout": 20},
        run_id="agent-grpc",
    )
    ciphertext = crypto_pack._caesar_transform(
        "this message contains enough english letters for a stable classical analysis " * 3,
        5,
    )
    crypto_result, crypto_ledger = run_agent_path(
        runtime=runtime,
        task=TaskSpec(
            task_id="agent-crypto",
            objective="Analyze the classical cipher.",
            task_type="cryptography",
            capability_packs=("crypto-analysis",),
        ),
        capability_id="crypto.classical.analyze",
        arguments={"text": ciphertext},
        run_id="agent-crypto",
    )

    assert websocket_result.status == RunStatus.SUCCEEDED
    assert websocket_result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert len(websocket_ledger.evidence_records()) >= 1
    assert grpc_result.status == RunStatus.SUCCEEDED, grpc_result.observations
    assert len(grpc_ledger.evidence_records()) >= 1
    assert crypto_result.status == RunStatus.SUCCEEDED
    assert len(crypto_ledger.evidence_records()) >= 1


def test_z3_and_sage_solver_contracts_and_python_dependency_preflight(tmp_path: Path) -> None:
    class FakeDecl:
        def __init__(self, name: str) -> None:
            self._name = name

        def name(self) -> str:
            return self._name

    class FakeModel:
        def decls(self):
            return [FakeDecl("x")]

        def eval(self, declaration, model_completion=True):
            del declaration, model_completion
            return "17"

    class FakeSolver:
        def set(self, **kwargs):
            self.timeout = kwargs["timeout"]

        def add(self, assertions):
            self.assertions = assertions

        def check(self):
            return 1

        def model(self):
            return FakeModel()

    class FakeZ3:
        @staticmethod
        def sat():
            return 1

        @staticmethod
        def unsat():
            return 2

        @staticmethod
        def parse_smt2_string(value):
            return [value]

        Solver = FakeSolver

    solved = crypto_pack._solve_with_z3(
        FakeZ3,
        smtlib="(declare-const x (_ BitVec 8))",
        timeout_ms=500,
    )
    assert solved["result"] == "sat"
    assert solved["model"] == {"x": "17"}

    class FakeSage:
        Integer = staticmethod(int)

        @staticmethod
        def factor(value):
            assert value == 75
            return [(3, 1), (5, 2)]

    factored = crypto_pack._factor_with_sage(
        FakeSage,
        integer_value=75,
        polynomial=None,
        modulus=None,
    )
    assert factored["factors"] == [
        {"factor": "3", "multiplicity": 1},
        {"factor": "5", "multiplicity": 2},
    ]
    assert factored["verified"] is True

    registry = CapabilityRegistry(
        (
            CapabilityDescriptor(
                capability_id="fixture.missing_module",
                domains=("fixture",),
                description="Requires a missing module.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                metadata={"python_modules": ("netsec_missing_v46_module",)},
            ),
            CapabilityDescriptor(
                capability_id="fixture.present_module",
                domains=("fixture",),
                description="Requires a standard module.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                metadata={"python_modules": ("json",)},
            ),
        ),
        {},
    )
    registry.register_handler(
        "fixture.missing_module",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda *_args, **_kwargs: {"kind": "x", "status": "ok"},
    )
    registry.register_handler(
        "fixture.present_module",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda *_args, **_kwargs: {"kind": "x", "status": "ok"},
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="preflight-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    preflight = {
        item.capability_id: item
        for item in registry.preflight(TaskSpec(task_id="task-preflight", objective="check"), environment)
    }
    assert preflight["fixture.missing_module"].status == "unavailable"
    assert "not installed" in preflight["fixture.missing_module"].reason
    assert preflight["fixture.present_module"].status == "available"

    domain_registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    assert domain_registry._capabilities["crypto.z3.solve"].metadata["python_modules"] == ("z3",)
    assert domain_registry._capabilities["crypto.sage.factor"].metadata["python_modules"] == ("sage",)
    dependency_preflight = {
        item.capability_id: item
        for item in domain_registry.preflight(
            TaskSpec(
                task_id="task-dependency-preflight",
                objective="Check optional solver dependencies.",
                capability_packs=("crypto-solvers", "api-transports", "host-ad-protocols"),
            ),
            environment,
        )
    }
    for capability_id, module_names in (
        ("crypto.z3.solve", ("z3",)),
        ("crypto.sage.factor", ("sage",)),
        ("api.websocket.receive", ("websockets",)),
        ("api.websocket.exchange", ("websockets",)),
        ("api.grpc.health", ("grpc",)),
        ("api.grpc.invoke", ("grpc", "google.protobuf")),
        ("ad.ldap.query", ("ldap3",)),
    ):
        item = dependency_preflight[capability_id]
        installed = True
        for module_name in module_names:
            try:
                installed = installed and importlib.util.find_spec(module_name) is not None
            except (ImportError, ModuleNotFoundError, ValueError):
                installed = False
        expected = "available" if installed else "unavailable"
        assert item.status == expected, (capability_id, item.reason)


def test_isolated_solver_worker_is_terminated_at_hard_timeout() -> None:
    started = time.monotonic()
    with pytest.raises(ToolTimeoutError, match="hard timeout"):
        crypto_pack._run_bounded_python(
            "import time; time.sleep(30)",
            {"kind": "blocking-test"},
            timeout_seconds=0.2,
        )
    assert time.monotonic() - started < 5.0


def test_new_wave_a_kinds_have_bilingual_frontend_labels() -> None:
    source = (ROOT / "apps" / "web" / "src" / "locales" / "runtimeV3Kinds.ts").read_text(
        encoding="utf-8"
    )
    kinds = (
        "recon_rdap_record",
        "recon_asn_record",
        "osint_source_registry",
        "api_websocket_transcript",
        "api_grpc_health",
        "api_grpc_response",
        "crypto_hash_analysis",
        "crypto_classical_analysis",
        "crypto_xor_analysis",
        "crypto_z3_result",
        "crypto_sage_factorization",
        "ad_ldap_query",
        "ad_smb_negotiate",
        "ad_kerberos_preflight",
        "ad_winrm_identify",
    )
    capabilities = (
        "recon.rdap.lookup",
        "recon.asn.inspect",
        "recon.nmap.scan",
        "osint.source.registry.lookup",
        "api.websocket.receive",
        "api.websocket.exchange",
        "api.grpc.health",
        "api.grpc.invoke",
        "crypto.hash.identify",
        "crypto.classical.analyze",
        "crypto.xor.analyze",
        "crypto.z3.solve",
        "crypto.sage.factor",
        "ad.ldap.query",
        "ad.smb.negotiate.inspect",
        "ad.kerberos.preflight.inspect",
        "ad.winrm.identify",
    )
    for kind in kinds:
        assert source.count(f'"runtimeV3.observationKind.{kind}"') == 2, kind
    for capability in capabilities:
        assert source.count(f'"runtimeV3.capability.{capability}"') == 2, capability


def test_all_capability_output_kinds_have_bilingual_frontend_labels(
    tmp_path: Path,
) -> None:
    from agent.tools.capability_outputs import CAPABILITY_OUTPUT_KINDS
    from agent.runtime import build_domain_pack_registry

    source = (ROOT / "apps" / "web" / "src" / "locales" / "runtimeV3Kinds.ts").read_text(
        encoding="utf-8"
    )
    zh_part, en_part = source.split("export const RUNTIME_V3_KINDS_EN", 1)
    output_kinds = sorted(
        {
            kind
            for values in CAPABILITY_OUTPUT_KINDS.values()
            for kind in values
        }
    )
    assert [
        kind
        for kind in output_kinds
        if f'"runtimeV3.observationKind.{kind}"' not in zh_part
    ] == []
    assert [
        kind
        for kind in output_kinds
        if f'"runtimeV3.observationKind.{kind}"' not in en_part
    ] == []

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    capability_ids = sorted(
        item.capability_id for item in registry._capabilities.values()
    )
    assert [
        capability_id
        for capability_id in capability_ids
        if f'"runtimeV3.capability.{capability_id}"' not in zh_part
    ] == []
    assert [
        capability_id
        for capability_id in capability_ids
        if f'"runtimeV3.capability.{capability_id}"' not in en_part
    ] == []
