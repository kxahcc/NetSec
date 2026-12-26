from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import agent.tools.extended_security_packs as extended_module  # noqa: E402
from agent.runtime.artifacts import ArtifactStore  # noqa: E402
from agent.runtime.approvals import InMemoryApprovalGate  # noqa: E402
from agent.tools.domain_packs import build_domain_pack_registry  # noqa: E402
from agent.providers.providers import ProcessResult  # noqa: E402
from agent.runtime.scope import PolicyEngine, ScopeEnvelope  # noqa: E402
from agent.runtime.tool_runtime import ToolRuntime  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


class RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str | None]] = []

    def run(self, argv, *, cwd=None, env=None, input_text=None):
        del env, input_text
        self.calls.append((list(argv), cwd))
        return ProcessResult(exit_code=0, stdout="fixture-output", stderr="")


def _execute(
    registry,
    *,
    capability_id: str,
    arguments: dict[str, object],
    pack: str,
    task_type: str,
):
    task = TaskSpec(
        task_id=f"task-{capability_id}",
        objective=f"Exercise {capability_id}.",
        task_type=task_type,
        capability_packs=(pack,),
    )
    return registry.execute(
        run_id=f"run-{capability_id}",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="extended-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_resource_scope_is_exact_or_hierarchical_and_fails_closed() -> None:
    capability = CapabilityDescriptor(
        capability_id="cloud.fixture",
        domains=("cloud",),
        description="Cloud scope fixture.",
        scope_type="resource",
    )
    policy = PolicyEngine(
        scope=ScopeEnvelope(("https://target.test",)),
        resource_scopes=("aws:account:123456789012", "k8s:cluster:prod"),
    )

    inside_account = policy.evaluate(
        capability,
        "aws:account:123456789012/role/auditor",
    )
    inside_cluster = policy.evaluate(
        capability,
        "k8s:cluster:prod/namespace/default",
    )
    outside = policy.evaluate(
        capability,
        "aws:account:999999999999/role/auditor",
    )

    assert inside_account.allowed is True
    assert inside_cluster.allowed is True
    assert outside.allowed is False
    assert "outside" in outside.reason


def test_cloud_capability_is_denied_before_provider_execution_outside_scope(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = RecordingRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="cloud-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(()),
            resource_scopes=("aws:account:123456789012",),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="task-cloud-scope",
        objective="Attempt an out-of-scope cloud read.",
        task_type="cloud",
        resource_scope_targets=("aws:account:123456789012",),
        capability_packs=("cloud",),
    )

    observation = runtime.execute(
        run_id="run-cloud-scope",
        step=0,
        task=task,
        capability_id="cloud.cli.run",
        arguments={
            "provider": "aws",
            "resource": "aws:account:999999999999",
            "argv": ["aws", "sts", "get-caller-identity"],
        },
    )

    assert observation.error_code == ActionErrorCode.SCOPE_DENIED
    assert runner.calls == []


def test_default_workspace_providers_run_through_tool_runtime(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "source.py").write_text("marker()\n", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="workspace-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(()),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )

    source_task = TaskSpec(
        task_id="task-source-default",
        objective="Index the default workspace.",
        task_type="vulnerability_discovery",
        capability_packs=("vulnerability-discovery",),
    )
    source = runtime.execute(
        run_id="run-source-default",
        step=0,
        task=source_task,
        capability_id="discovery.source.index",
        arguments={},
    )
    osint_task = TaskSpec(
        task_id="task-osint-text",
        objective="Extract entities from supplied text.",
        task_type="osint",
        capability_packs=("osint",),
    )
    entities = runtime.execute(
        run_id="run-osint-text",
        step=0,
        task=osint_task,
        capability_id="osint.entity.extract",
        arguments={"text": "contact analyst@target.test"},
    )

    assert source.status == "ok"
    assert any(row["path"] == "source.py" for row in source.payload["files"])
    assert entities.status == "ok"
    assert "analyst@target.test" in entities.payload["emails"]


def test_recon_dns_provider_uses_the_real_handler(monkeypatch) -> None:
    monkeypatch.setattr(
        extended_module.socket,
        "getaddrinfo",
        lambda host, port, type: [
            (2, 1, 6, "", (host, 443, 0, 0)),
        ],
    )
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")

    observation = _execute(
        registry,
        capability_id="recon.dns.resolve",
        arguments={"target": "https://target.test"},
        pack="recon",
        task_type="recon",
    )

    assert observation.status == "ok"
    assert observation.payload["host"] == "target.test"
    assert observation.payload["addresses"] == ["target.test"]


def test_recon_network_expansion_is_bounded_and_scope_compatible() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")

    observation = _execute(
        registry,
        capability_id="recon.network.expand",
        arguments={"target": "192.0.2.0/30", "limit": 10},
        pack="recon",
        task_type="recon",
    )

    assert observation.status == "ok"
    assert observation.payload["hosts"] == ["192.0.2.1", "192.0.2.2"]
    assert observation.payload["network"] == "192.0.2.0/30"


def test_osint_entity_and_api_schema_providers_preserve_structured_evidence() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")

    entities = _execute(
        registry,
        capability_id="osint.entity.extract",
        arguments={
            "text": "See https://target.test/a and analyst@target.test CVE-2026-1234"
        },
        pack="osint",
        task_type="osint",
    )
    schema = _execute(
        registry,
        capability_id="api.schema.inspect",
        arguments={
            "data": json.dumps(
                {
                    "openapi": "3.1.0",
                    "paths": {
                        "/users/{id}": {
                            "get": {"operationId": "getUser"},
                            "delete": {"operationId": "deleteUser"},
                        }
                    },
                }
            )
        },
        pack="api-schema",
        task_type="api",
    )

    assert "https://target.test/a" in entities.payload["urls"]
    assert "analyst@target.test" in entities.payload["emails"]
    assert "CVE-2026-1234" in entities.payload["cves"]
    assert schema.payload["openapi"] == "3.1.0"
    assert {row["method"] for row in schema.payload["operations"]} == {
        "GET",
        "DELETE",
    }


def test_cloud_iam_and_kubernetes_analysis_are_structured() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")
    iam = _execute(
        registry,
        capability_id="cloud.iam.policy.analyze",
        arguments={
            "data": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:*",
                        "Resource": "*",
                    },
                }
            )
        },
        pack="cloud",
        task_type="cloud",
    )
    k8s = _execute(
        registry,
        capability_id="cloud.k8s.manifest.inspect",
        arguments={
            "data": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata: {name: risky, namespace: prod}\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      hostNetwork: true\n"
                "      containers:\n"
                "        - name: app\n"
                "          image: app:latest\n"
                "          securityContext: {privileged: true, runAsUser: 0}\n"
            )
        },
        pack="cloud",
        task_type="cloud",
    )

    statement = iam.payload["statements"][0]
    assert statement["wildcard_action"] is True
    assert statement["wildcard_resource"] is True
    assert k8s.payload["objects"][0]["name"] == "risky"
    assert set(k8s.payload["objects"][0]["findings"]) == {
        "container_runs_as_root",
        "host_network",
        "privileged_container",
    }


def test_repair_provider_writes_replaces_and_runs_tests(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = RecordingRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )

    written = _execute(
        registry,
        capability_id="repair.file.write",
        arguments={"path": "app/config.txt", "content": "mode=old\n"},
        pack="repair",
        task_type="repair",
    )
    replaced = _execute(
        registry,
        capability_id="repair.file.replace",
        arguments={"path": "app/config.txt", "old": "old", "new": "fixed"},
        pack="repair",
        task_type="repair",
    )
    tested = _execute(
        registry,
        capability_id="repair.test.run",
        arguments={"argv": ["python3", "-m", "pytest", "-q"], "cwd": "app"},
        pack="repair",
        task_type="repair",
    )

    assert written.status == "ok"
    assert replaced.status == "ok"
    assert (workspace / "app" / "config.txt").read_text(encoding="utf-8") == "mode=fixed\n"
    assert tested.payload["stdout"] == "fixture-output"
    assert runner.calls[-1][0] == ["python3", "-m", "pytest", "-q"]


def test_repair_provider_applies_a_validated_unified_diff(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "app.py"
    target.write_text("value = 1\nprint(value)\n", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    patch = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-value = 1\n"
        "+value = 2\n"
        " print(value)\n"
    )

    observation = _execute(
        registry,
        capability_id="repair.patch.apply",
        arguments={"path": "app.py", "patch": patch},
        pack="repair",
        task_type="repair",
    )

    assert observation.status == "ok"
    assert observation.payload["hunks"] == 1
    assert target.read_text(encoding="utf-8") == "value = 2\nprint(value)\n"


def test_pwn_cloud_discovery_and_timeline_providers_are_executable(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "source.py").write_text("dangerous_sink(input)\n", encoding="utf-8")
    runner = RecordingRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )

    pattern = _execute(
        registry,
        capability_id="pwn.pattern.generate",
        arguments={"length": 12},
        pack="binary-pwn",
        task_type="pwn",
    )
    cloud = _execute(
        registry,
        capability_id="cloud.cli.run",
        arguments={
            "provider": "aws",
            "resource": "aws:account:123456789012",
            "argv": ["aws", "sts", "get-caller-identity"],
        },
        pack="cloud",
        task_type="cloud",
    )
    index = _execute(
        registry,
        capability_id="discovery.source.index",
        arguments={"path": "."},
        pack="vulnerability-discovery",
        task_type="vulnerability_discovery",
    )
    timeline = _execute(
        registry,
        capability_id="forensics.timeline",
        arguments={"path": "."},
        pack="forensics-timeline",
        task_type="forensics",
    )

    assert len(pattern.payload["value"]) == 12
    assert cloud.status == "ok"
    assert any(row["path"] == "source.py" for row in index.payload["files"])
    assert any(row["path"] == "source.py" for row in timeline.payload["events"])


def test_pwn_process_run_measures_exploit_reliability_with_bounded_trials(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    class ReliabilityRunner(RecordingRunner):
        def __init__(self) -> None:
            super().__init__()
            self.attempt = 0

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del env, input_text
            self.attempt += 1
            self.calls.append((list(argv), cwd))
            success = self.attempt in {1, 3}
            return ProcessResult(
                exit_code=0 if success else 139,
                stdout="PWN_OK" if success else "segmentation fault",
                stderr="",
            )

    runner = ReliabilityRunner()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
    )
    observation = _execute(
        registry,
        capability_id="pwn.process.run",
        arguments={
            "argv": ["./exploit"],
            "repeat": 4,
            "success_marker": "PWN_OK",
        },
        pack="binary-pwn",
        task_type="pwn",
    )

    assert observation.status == "error"
    assert observation.payload["repeat"] == 4
    assert observation.payload["success_count"] == 2
    assert observation.payload["success_rate"] == 0.5
    assert observation.payload["success_marker_used"] is True
    assert len(observation.payload["attempts"]) == 4
    assert len(runner.calls) == 4
    assert "2/4" in observation.summary


def test_extended_pack_descriptors_are_not_model_workflow_dsl() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")
    forbidden = {
        "session_id",
        "session",
        "cleanup_for",
        "mutation_id",
        "obligation_id",
        "claim_repair",
        "settlement",
    }
    for capability_id in (
        "recon.dns.resolve",
        "osint.http.read",
        "cloud.cli.run",
        "repair.file.replace",
        "discovery.source.index",
        "pwn.pattern.generate",
        "api.schema.inspect",
        "adversarial.command.run",
        "forensics.timeline",
    ):
        capability = registry._capabilities[capability_id]
        assert not (
            {str(key).casefold() for key in capability.input_schema} & forbidden
        )
