from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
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


def _evidence_model(capability_id: str, arguments: dict[str, object]):
    class RealDomainModel:
        phase = 0

        def decide(self, context, capabilities) -> AgentAction:
            del capabilities
            if self.phase == 0:
                self.phase = 1
                return AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id=capability_id,
                    arguments=arguments,
                )
            if self.phase == 1:
                latest = context.latest_observations[-1]
                assert latest["has_evidence"] is True, latest
                self.phase = 2
                return AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="The domain fixture was observed through the real capability path.",
                )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="domain evidence verified")

    return RealDomainModel()


class AcceptedJudge:
    last_usage: dict[str, object] = {}

    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="the observed fixture supports the exact claim",
            evidence_refs=claim.evidence_refs,
            judge_id="real-domain-holdout-judge",
        )


class AcceptedObjectiveProvider:
    def chat(self, messages, **kwargs):
        del messages, kwargs

        class Result:
            message = {
                "content": '{"status":"accepted","reason":"fixture objective satisfied"}'
            }

        return Result()


@pytest.fixture()
def local_http_target():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.end_headers()
            self.wfile.write(b"domain-marker")

        def log_message(self, _format, *args):
            del args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/marker"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _fixture(
    tmp_path: Path,
    task_type: str,
    http_target: str,
) -> tuple[str, str, str, dict[str, object], tuple[str, ...]]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    source = workspace / "app.py"
    source.write_text("API_TOKEN = 'domain-marker'\n", encoding="utf-8")
    binary = workspace / "challenge.bin"
    binary.write_bytes(b"\x7fELFdomain-marker\x00\x01")
    forensic = workspace / "evidence.img"
    forensic.write_bytes(b"PK\x03\x04domain-marker")
    challenge = workspace / "challenge.txt"
    challenge.write_text("challenge marker flag{domain-marker}", encoding="utf-8")
    fixtures = {
        "web": (
            "web-api",
            "web.http.request",
            http_target,
            {"url": http_target, "method": "GET"},
            (http_target,),
        ),
        "api": (
            "web-api",
            "api.http.request",
            http_target,
            {"url": http_target, "method": "GET"},
            (http_target,),
        ),
        "whitebox": (
            "exec-whitebox",
            "whitebox.file.read",
            str(source),
            {"path": str(source)},
            (),
        ),
        "cryptography": (
            "crypto",
            "crypto.transform",
            "",
            {"operation": "base64_decode", "data": "ZG9tYWluLW1hcmtlcg=="},
            (),
        ),
        "reverse": (
            "binary-re",
            "binary.inspect",
            str(binary),
            {"path": str(binary)},
            (),
        ),
        "forensics": (
            "forensics",
            "forensics.inspect",
            str(forensic),
            {"path": str(forensic)},
            (),
        ),
        "ctf": (
            "ctf",
            "ctf.flag.scan",
            "https://target.test",
            {"path": str(challenge)},
            ("https://target.test",),
        ),
        "host": (
            "host-ad",
            "ad.directory.lookup",
            "directory://fixture",
            {"query": "(&(objectClass=user))"},
            (),
        ),
    }
    return fixtures[task_type]


@pytest.mark.parametrize(
    "task_type",
    ["web", "api", "whitebox", "cryptography", "reverse", "forensics", "ctf", "host"],
)
def test_real_domain_pack_holdout_uses_actual_handlers_and_evidence(
    tmp_path: Path,
    local_http_target: str,
    task_type: str,
) -> None:
    workspace = tmp_path / "workspace"
    pack, capability_id, target, arguments, scope_targets = _fixture(
        tmp_path,
        task_type,
        local_http_target,
    )

    def lookup(_arguments):
        return {"entries": [{"displayName": "domain-marker"}]}

    registry = build_domain_pack_registry(
        workspace=workspace,
        directory_query=lookup,
    )
    execution_task_type = "general" if task_type == "ctf" else task_type
    task = TaskSpec(
        task_id=f"task-{task_type}",
        objective=f"Complete the real {task_type} fixture.",
        task_type=execution_task_type,
        target=target,
        capability_packs=(pack,),
    )
    capability = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == capability_id
    )
    ledger = EvidenceLedger()
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local-holdout",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            supports_shell=True,
            supports_binary_execution=True,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(scope_targets),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts" / task_type),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    store = RuntimeV3SQLiteStore(tmp_path / f"{task_type}.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=workspace,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    outcome = manager.run_sync(
        RuntimeV3RunRequest(
            objective=task.objective,
            target=target,
                task_type=execution_task_type,
            capability_packs=(pack,),
            scope_targets=scope_targets,
        ),
        run_id=f"real-{task_type}",
        bundle_factory=lambda _task, _request: RuntimeV3ExecutionBundle(
            model=_evidence_model(capability_id, arguments),
            tools=ToolRuntimeAdapter(runtime),
            capabilities=(capability,),
            verifier=ModelBackedOutcomeVerifier(
                ledger,
                AcceptedObjectiveProvider(),
                model_identity="real-domain-holdout-verifier",
            ),
            judge=AcceptedJudge(),
            evidence_ledger=ledger,
            approval_gate=runtime.approvals,
        ),
    )

    assert outcome.status == RunStatus.SUCCEEDED, outcome
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count >= 1
    assert outcome.report_status == "final"
    store.close()
