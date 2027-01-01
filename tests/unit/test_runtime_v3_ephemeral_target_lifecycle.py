from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "execution"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from netsec_execution_service.target_lifecycle import (  # noqa: E402
    DEFAULT_HEALTH_PROBE_IMAGE,
    DockerCommandResult,
    DockerEphemeralTargetManager,
    TargetLifecycleError,
)
import netsec_execution_service.target_lifecycle as target_lifecycle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ManagedTargetSpec,
    Observation,
    OutcomeContract,
    OutcomeKind,
    TargetLifecycleMode,
    TaskSpec,
    RunEventType,
)
from netsec_runtime_v3_cli.headless_target_lifecycle import (  # noqa: E402
    EphemeralTargetResetToolAdapter,
)


FIXED_NOW = datetime(2026, 12, 24, 15, 0, tzinfo=timezone.utc)


class FakeDocker:
    """Small stateful Docker CLI double that records the exact argv boundary."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.networks: dict[str, dict[str, Any]] = {}
        self.containers: dict[str, dict[str, Any]] = {}
        self.network_endpoints: dict[str, set[str]] = {}
        self._next_ip = 5
        self.insecure_container = False
        self.fail_next_run = ""
        self.timeout_next_run_after_create = False
        self.delayed_run_visible_after_inspections = 0
        self.deferred_run_args: list[str] | None = None
        self.inspect_timeouts_remaining = 0
        self.rm_timeouts_remaining = 0
        self.kill_timeouts_remaining = 0
        self.network_create_timeouts_remaining = 0

    def __call__(self, argv: list[str], _timeout: float) -> DockerCommandResult:
        args = [str(item) for item in argv]
        self.calls.append(args)
        engine, resource = args[0], args[1]
        assert engine == "docker"
        if resource == "image" and args[2] == "inspect":
            return DockerCommandResult(0, "sha256:target-image")
        if resource == "network":
            return self._network(args)
        if resource == "run":
            if self.timeout_next_run_after_create:
                self.timeout_next_run_after_create = False
                if self.delayed_run_visible_after_inspections > 0:
                    self.deferred_run_args = list(args)
                else:
                    self._run(args)
                raise TargetLifecycleError(
                    "detached docker run CLI timed out after daemon start"
                )
            return self._run(args)
        if resource == "kill":
            name = args[-1]
            if name not in self.containers:
                return DockerCommandResult(1, "", f"No such container: {name}")
            if self.kill_timeouts_remaining > 0:
                self.kill_timeouts_remaining -= 1
                raise TargetLifecycleError("transient docker kill CLI timeout")
            self.containers[name]["State"]["Running"] = False
            return DockerCommandResult(0, name)
        if resource == "rm":
            if self.rm_timeouts_remaining > 0:
                self.rm_timeouts_remaining -= 1
                raise TargetLifecycleError("transient docker rm CLI timeout")
            name = args[-1]
            item = self.containers.get(name)
            if item is not None and item["State"]["Running"] is True:
                return DockerCommandResult(
                    1,
                    "",
                    "container is running; remove it after stopping it",
                )
            self.containers.pop(name, None)
            return DockerCommandResult(0, name)
        if resource == "restart":
            return DockerCommandResult(0, args[-1])
        if resource == "container" and args[2] == "inspect":
            if self.deferred_run_args is not None:
                if self.delayed_run_visible_after_inspections > 0:
                    self.delayed_run_visible_after_inspections -= 1
                    return DockerCommandResult(1, "", "No such container")
                deferred = list(self.deferred_run_args)
                self.deferred_run_args = None
                self._run(deferred)
            if self.inspect_timeouts_remaining > 0:
                self.inspect_timeouts_remaining -= 1
                raise TargetLifecycleError(
                    "transient docker inspect CLI timeout"
                )
            name = args[-1]
            item = self.containers.get(name)
            return (
                DockerCommandResult(1, "", "No such container")
                if item is None
                else DockerCommandResult(0, json.dumps([item]))
            )
        raise AssertionError(f"unexpected docker argv: {args}")

    def _network(self, args: list[str]) -> DockerCommandResult:
        if args[2] == "inspect":
            name = args[-1]
            item = self.networks.get(name)
            return (
                DockerCommandResult(1, "", "No such network")
                if item is None
                else DockerCommandResult(0, json.dumps([item]))
            )
        if args[2] == "create":
            labels: dict[str, str] = {}
            name = args[-1]
            for index, item in enumerate(args):
                if item == "--label" and index + 1 < len(args):
                    key, _, value = args[index + 1].partition("=")
                    labels[key] = value
            self.networks[name] = {
                "Name": name,
                "Id": "network-id",
                "Internal": "--internal" in args,
                "Labels": labels,
            }
            if self.network_create_timeouts_remaining > 0:
                self.network_create_timeouts_remaining -= 1
                raise TargetLifecycleError(
                    "docker network create CLI timed out after daemon mutation"
                )
            return DockerCommandResult(0, "network-id")
        if args[2] == "rm":
            name = args[-1]
            if self.network_endpoints.get(name):
                return DockerCommandResult(
                    1,
                    "",
                    f"network {name} has active endpoints",
                )
            self.networks.pop(name, None)
            return DockerCommandResult(0, name)
        raise AssertionError(f"unexpected network argv: {args}")

    def _run(self, args: list[str]) -> DockerCommandResult:
        if "--pull=never" in args:
            return DockerCommandResult(0, "probe completed")
        if self.fail_next_run:
            message = self.fail_next_run
            self.fail_next_run = ""
            return DockerCommandResult(1, "", message)
        name = args[args.index("--name") + 1]
        network = args[args.index("--network") + 1]
        if "--ip" in args:
            return DockerCommandResult(
                1,
                "",
                "user specified IP address is supported only when connecting "
                "to networks with user configured subnets",
            )
        allocated_ip = f"172.30.0.{self._next_ip}"
        self._next_ip += 1
        labels: dict[str, str] = {}
        for index, item in enumerate(args):
            if item == "--label" and index + 1 < len(args):
                key, _, value = args[index + 1].partition("=")
                labels[key] = value
        self.containers[name] = {
            "Id": "container-id",
            "State": {"Running": True},
            "Config": {"Labels": labels},
            "HostConfig": {
                "ReadonlyRootfs": (
                    "--read-only" in args and not self.insecure_container
                ),
                "CapDrop": ["ALL"],
                "CapAdd": [
                    args[index + 1]
                    for index, item in enumerate(args)
                    if item == "--cap-add" and index + 1 < len(args)
                ],
                "SecurityOpt": ["no-new-privileges:true"],
                "PidMode": "",
                "NetworkMode": network,
                "Privileged": False,
            },
            "Mounts": [{"Type": "tmpfs", "Destination": "/tmp"}],
            "NetworkSettings": {
                "Networks": {network: {"IPAddress": allocated_ip}}
            },
        }
        return DockerCommandResult(0, "container-id")


def _task(*, target: str = "", writable_root: bool = False) -> TaskSpec:
    return TaskSpec(
        task_id="task-ephemeral",
        objective="Solve the isolated challenge.",
        task_type="ctf",
        target=target,
        adapter_id="ctf-isolated",
        environment_id="runtime-v3-isolated-container",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        outcome_contract=OutcomeContract(
            outcome_id="outcome-ephemeral",
            kind=OutcomeKind.CTF,
            evaluator_required=True,
        ),
        metadata={
            "managed_target": ManagedTargetSpec(
                image="netsec/example-target:test",
                container_port=8080,
                health_path="/ready",
                environment={"CHALLENGE_MODE": "test"},
                writable_root=writable_root,
            ).model_dump(mode="json")
        },
    )


def _environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="runtime-v3-isolated-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        supports_shell=True,
        supports_binary_execution=True,
        supports_persistent_workspace=True,
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/sandbox:test",
                "network_mode": "none",
            }
        },
    )


def _manager(fake: FakeDocker) -> DockerEphemeralTargetManager:
    return DockerEphemeralTargetManager(
        command_runner=fake,
        health_probe=lambda _spec, _target: True,
        which=lambda _engine: "/usr/bin/docker",
        clock=lambda: FIXED_NOW,
        sleeper=lambda _seconds: None,
    )


class _RecordingEventStore:
    def __init__(self) -> None:
        self.records: list[Any] = []

    def append_event(
        self,
        run_id,
        event_type,
        payload,
        *,
        actor="",
        idempotency_key="",
    ):
        record = SimpleNamespace(
            run_id=run_id,
            event_type=event_type,
            payload=payload,
            actor=actor,
            idempotency_key=idempotency_key,
        )
        self.records.append(record)
        return record

    def events(self, run_id):
        return tuple(item for item in self.records if item.run_id == run_id)


class _RecordingTools:
    def __init__(self, capabilities: tuple[CapabilityDescriptor, ...]) -> None:
        self._capabilities = capabilities
        self.calls: list[tuple[str, str]] = []

    def capabilities_for_task(self, _task):
        return self._capabilities

    def execute(self, run_id, step, action, current_task):
        self.calls.append((action.tool_id, current_task.target))
        return Observation(
            observation_id=f"obs-{run_id}-{step}-recorded",
            run_id=run_id,
            step=step,
            kind="tool_result",
            status="ok",
            source_capability=action.tool_id,
            trust_level="capability",
            target=current_task.target,
            summary="executed",
            payload={"executed": True},
        )


def _adapter_capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="python.execute",
            domains=("python", "exec"),
            description="Execute a Python snippet.",
            input_schema={"type": "object", "properties": {"script": {"type": "string"}}},
            scope_type="none",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            risk="high",
        ),
        CapabilityDescriptor(
            capability_id="artifact.read",
            domains=("workspace",),
            description="Read a local artifact.",
            input_schema={"type": "object", "properties": {"artifact_id": {"type": "string"}}},
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            risk="low",
        ),
    )


def test_ephemeral_target_is_provisioned_inside_isolated_network_and_disposed() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    materialized = manager.materialize(
        run_id="run-ephemeral",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    assert materialized.handle is not None
    handle = materialized.handle
    assert handle["lifecycle"] == "ephemeral"
    assert handle["owner"] == "platform"
    assert handle["target"] == "http://172.30.0.5:8080"
    assert materialized.task.target == handle["target"]
    assert materialized.task.metadata["scope_targets"] == [handle["target"]]
    assert (
        materialized.environment.limits["container"]["network_mode"]
        == handle["network_name"]
    )
    assert (
        materialized.task.metadata["environment"]["limits"]["container"]["network_mode"]
        == handle["network_name"]
    )

    run_call = next(call for call in fake.calls if call[1] == "run")
    assert "--read-only" in run_call
    assert run_call[run_call.index("--cap-drop") + 1] == "ALL"
    assert run_call[run_call.index("--security-opt") + 1] == "no-new-privileges"
    assert run_call[run_call.index("--network") + 1] == handle["network_name"]
    assert not any("docker.sock" in item for item in run_call)
    assert "-v" not in run_call and "--volume" not in run_call
    assert not any(item.startswith("--env-file") for item in run_call)
    assert "CHALLENGE_MODE=test" in run_call

    proof = manager.dispose(run_id="run-ephemeral", task=materialized.task)

    assert proof is not None
    assert proof["cleanup_verified"] is True
    assert proof["container_absent"] is True
    assert proof["network_absent"] is True
    assert not fake.containers
    assert not fake.networks
    sample_cleanup_calls = [
        call
        for call in fake.calls
        if call[:2] in (["docker", "kill"], ["docker", "rm"])
    ]
    assert sample_cleanup_calls[-2][:3] == [
        "docker",
        "kill",
        handle["container_name"],
    ]
    assert sample_cleanup_calls[-1][:3] == [
        "docker",
        "rm",
        handle["container_name"],
    ]


def test_default_health_probe_uses_bounded_network_sidecar_when_host_cannot_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeDocker()
    monkeypatch.setattr(
        target_lifecycle,
        "_default_health_probe",
        lambda _spec, _target: False,
    )
    manager = DockerEphemeralTargetManager(
        command_runner=fake,
        which=lambda _engine: "/usr/bin/docker",
        clock=lambda: FIXED_NOW,
        sleeper=lambda _seconds: None,
    )

    materialized = manager.materialize(
        run_id="run-sidecar-probe",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.handle is not None
    probe = next(
        call
        for call in fake.calls
        if call[1] == "run" and "--pull=never" in call
    )
    assert "--network" in probe
    assert probe[probe.index("--network") + 1] == materialized.handle["network_name"]
    assert "--cap-drop" in probe and "ALL" in probe
    assert "no-new-privileges" in probe
    assert "--read-only" in probe
    assert "--mount" not in probe and "--volume" not in probe
    assert DEFAULT_HEALTH_PROBE_IMAGE in probe
    assert materialized.handle["target"] == "http://172.30.0.5:8080"

    proof = manager.dispose(run_id="run-sidecar-probe", task=materialized.task)
    assert proof is not None and proof["cleanup_verified"] is True


def test_detached_run_timeout_adopts_only_verified_running_container() -> None:
    fake = FakeDocker()
    fake.timeout_next_run_after_create = True
    manager = _manager(fake)

    materialized = manager.materialize(
        run_id="run-run-cli-timeout",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    assert materialized.handle is not None
    assert materialized.handle["target"] == "http://172.30.0.5:8080"

    proof = manager.dispose(run_id="run-run-cli-timeout", task=materialized.task)
    assert proof is not None and proof["cleanup_verified"] is True


def test_detached_run_timeout_waits_briefly_for_daemon_start_visibility() -> None:
    fake = FakeDocker()
    fake.timeout_next_run_after_create = True
    fake.delayed_run_visible_after_inspections = 2
    manager = _manager(fake)

    materialized = manager.materialize(
        run_id="run-delayed-visibility",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    assert materialized.handle is not None
    assert fake.deferred_run_args is None
    proof = manager.dispose(
        run_id="run-delayed-visibility",
        task=materialized.task,
    )
    assert proof is not None and proof["cleanup_verified"] is True


def test_network_create_timeout_adopts_verified_run_network() -> None:
    fake = FakeDocker()
    fake.network_create_timeouts_remaining = 1
    manager = _manager(fake)

    materialized = manager.materialize(
        run_id="run-network-create-timeout",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    assert materialized.handle is not None
    create_calls = [
        call
        for call in fake.calls
        if call[:3] == ["docker", "network", "create"]
    ]
    assert len(create_calls) == 1
    proof = manager.dispose(
        run_id="run-network-create-timeout",
        task=materialized.task,
    )
    assert proof is not None and proof["cleanup_verified"] is True


def test_transient_inspect_timeout_retries_without_discarding_target() -> None:
    fake = FakeDocker()
    fake.inspect_timeouts_remaining = 1
    manager = _manager(fake)

    materialized = manager.materialize(
        run_id="run-inspect-retry",
        task=_task(),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    assert materialized.handle is not None
    inspect_calls = [
        call
        for call in fake.calls
        if call[:3] == ["docker", "container", "inspect"]
    ]
    assert len(inspect_calls) >= 2

    proof = manager.dispose(run_id="run-inspect-retry", task=materialized.task)
    assert proof is not None and proof["cleanup_verified"] is True


def test_transient_remove_timeout_retries_until_cleanup_is_verified() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    materialized = manager.materialize(
        run_id="run-remove-retry",
        task=_task(),
        environment=_environment(),
    )
    fake.rm_timeouts_remaining = 1

    proof = manager.dispose(
        run_id="run-remove-retry",
        task=materialized.task,
    )

    remove_calls = [
        call for call in fake.calls if call[:2] == ["docker", "rm"]
    ]
    assert len(remove_calls) >= 2
    assert proof is not None
    assert proof["cleanup_verified"] is True


def test_transient_kill_timeout_retries_cleanup_round_until_absent() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    materialized = manager.materialize(
        run_id="run-kill-retry",
        task=_task(),
        environment=_environment(),
    )
    fake.kill_timeouts_remaining = 1

    proof = manager.dispose(
        run_id="run-kill-retry",
        task=materialized.task,
    )

    kill_calls = [
        call for call in fake.calls if call[:2] == ["docker", "kill"]
    ]
    assert len(kill_calls) >= 2
    assert proof is not None
    assert proof["cleanup_verified"] is True
    assert proof["container_absent"] is True


def test_ephemeral_target_recovers_running_container_for_resume() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-resume",
        task=_task(),
        environment=_environment(),
    )
    recovered = manager.materialize(
        run_id="run-resume",
        task=_task(),
        environment=_environment(),
    )

    assert first.provisioned is True
    assert recovered.provisioned is False
    assert recovered.handle is not None
    assert recovered.handle["container_name"] == first.handle["container_name"]
    assert recovered.handle["target"] == first.handle["target"]
    second = manager.materialize(
        run_id="run-resume",
        task=recovered.task,
        environment=recovered.environment,
    )
    assert second.provisioned is False
    assert second.handle is not None
    assert second.handle["target"] == first.handle["target"]


def test_ephemeral_target_reprovisions_only_after_verified_disposal() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-reprovision",
        task=_task(),
        environment=_environment(),
    )
    assert first.handle is not None
    assert first.handle["generation"] == 1

    proof = manager.dispose(run_id="run-reprovision", task=first.task)
    assert proof is not None
    assert proof["cleanup_verified"] is True
    assert proof["generation"] == 1

    with pytest.raises(TargetLifecycleError, match="container is missing"):
        manager.materialize(
            run_id="run-reprovision",
            task=first.task,
            environment=first.environment,
        )

    second = manager.materialize(
        run_id="run-reprovision",
        task=first.task,
        environment=first.environment,
        allow_reprovision=True,
    )
    assert second.provisioned is True
    assert second.handle is not None
    assert second.handle["generation"] == 2
    assert second.task.metadata["target_lifecycle_handle"]["generation"] == 2
    assert sorted(fake.containers) == [second.handle["container_name"]]
    assert sorted(fake.networks) == [second.handle["network_name"]]
    labels = fake.containers[second.handle["container_name"]]["Config"]["Labels"]
    assert labels["netsec.v3.target_generation"] == "2"


def test_ephemeral_target_reprovision_respects_generation_floor_after_reset() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-reset-floor",
        task=_task(),
        environment=_environment(),
    )
    reset = manager.reset(
        run_id="run-reset-floor",
        task=first.task,
        environment=first.environment,
    )
    assert reset.materialization.handle["generation"] == 2
    disposed = manager.dispose(
        run_id="run-reset-floor",
        task=reset.materialization.task,
    )
    assert disposed is not None and disposed["cleanup_verified"] is True

    resumed = manager.materialize(
        run_id="run-reset-floor",
        task=first.task,
        environment=first.environment,
        allow_reprovision=True,
        minimum_generation=2,
    )

    assert resumed.provisioned is True
    assert resumed.handle is not None
    assert resumed.handle["generation"] == 3
    labels = fake.containers[resumed.handle["container_name"]]["Config"]["Labels"]
    assert labels["netsec.v3.target_generation"] == "3"


def test_ephemeral_target_rejects_container_below_resume_generation_floor() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-stale-floor",
        task=_task(),
        environment=_environment(),
    )

    with pytest.raises(TargetLifecycleError, match="moved backwards"):
        manager.materialize(
            run_id="run-stale-floor",
            task=first.task,
            environment=first.environment,
            allow_reprovision=True,
            minimum_generation=2,
        )


def test_ephemeral_target_defers_owned_network_cleanup_while_sandbox_remains() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-resume-sandbox",
        task=_task(),
        environment=_environment(),
    )
    assert first.handle is not None
    network_name = first.handle["network_name"]
    fake.network_endpoints[network_name] = {"run-sandbox"}

    proof = manager.dispose(run_id="run-resume-sandbox", task=first.task)

    assert proof is not None
    assert proof["cleanup_verified"] is True
    assert proof["container_absent"] is True
    assert proof["network_absent"] is False
    assert proof["network_preserved"] is True
    assert proof["network_cleanup_deferred"] is True
    assert proof["errors"] == []
    assert network_name in fake.networks

    resumed = manager.materialize(
        run_id="run-resume-sandbox",
        task=first.task,
        environment=first.environment,
        allow_reprovision=True,
    )

    assert resumed.provisioned is True
    assert resumed.handle is not None
    assert resumed.handle["generation"] == 2
    assert resumed.handle["network_name"] == network_name
    assert network_name in fake.networks


def test_ephemeral_target_never_preserves_a_network_owned_by_another_run() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-owned-network",
        task=_task(),
        environment=_environment(),
    )
    assert first.handle is not None
    network_name = first.handle["network_name"]
    fake.network_endpoints[network_name] = {"foreign-sandbox"}
    fake.networks[network_name]["Labels"]["netsec.v3.run_id"] = "another-run"

    proof = manager.dispose(run_id="run-owned-network", task=first.task)

    assert proof is not None
    assert proof["cleanup_verified"] is False
    assert proof["network_preserved"] is False
    assert proof["network_cleanup_deferred"] is False
    assert any("belongs to another Run" in error for error in proof["errors"])


def test_ephemeral_target_adopts_newer_generation_after_interrupted_resume() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    first = manager.materialize(
        run_id="run-interrupted-reprovision",
        task=_task(),
        environment=_environment(),
    )
    assert first.handle is not None
    container_name = first.handle["container_name"]
    fake.containers[container_name]["Config"]["Labels"][
        "netsec.v3.target_generation"
    ] = "2"

    with pytest.raises(TargetLifecycleError, match="generation changed"):
        manager.materialize(
            run_id="run-interrupted-reprovision",
            task=first.task,
            environment=first.environment,
        )

    adopted = manager.materialize(
        run_id="run-interrupted-reprovision",
        task=first.task,
        environment=first.environment,
        allow_reprovision=True,
    )
    assert adopted.provisioned is False
    assert adopted.handle is not None
    assert adopted.handle["generation"] == 2
    assert adopted.handle["recovered"] is True
    assert adopted.task.metadata["target_lifecycle_handle"]["generation"] == 2


def test_ephemeral_target_reset_and_cleanup_proof_are_explicit() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    materialized = manager.materialize(
        run_id="run-reset",
        task=_task(),
        environment=_environment(),
    )

    reset = manager.reset(
        run_id="run-reset",
        task=materialized.task,
        environment=materialized.environment,
    )
    assert reset.cleanup_proof["cleanup_verified"] is True
    assert reset.cleanup_proof["network_preserved"] is True
    assert reset.materialization.provisioned is True
    assert reset.materialization.handle is not None
    assert reset.materialization.handle["generation"] == 2
    assert reset.materialization.handle["target"] == "http://172.30.0.6:8080"
    assert reset.materialization.handle["target"] != materialized.handle["target"]
    assert sum(1 for call in fake.calls if call[1] == "run") == 2
    assert not any(call[1] == "restart" for call in fake.calls)
    assert not any("--ip" in call for call in fake.calls)
    assert not any(
        call[1] == "network" and call[2] == "rm"
        for call in fake.calls
    )


def test_ephemeral_reset_adapter_reprovisions_fresh_generation_for_root() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    task = _task().model_copy(update={"agent_instance_id": "root-ephemeral"})
    materialized = manager.materialize(
        run_id="run-adapter-reset",
        task=task,
        environment=_environment(),
    )

    class EventStore:
        def __init__(self) -> None:
            self.records: list[Any] = []

        def append_event(
            self,
            run_id,
            event_type,
            payload,
            *,
            actor="",
            idempotency_key="",
        ):
            record = SimpleNamespace(
                run_id=run_id,
                event_type=event_type,
                payload=payload,
                actor=actor,
                idempotency_key=idempotency_key,
            )
            self.records.append(record)
            return record

        def events(self, run_id):
            return tuple(item for item in self.records if item.run_id == run_id)

    class UnderlyingTools:
        def execute(self, run_id, step, action, current_task):
            raise AssertionError("reset must not reach underlying target tools")

    store = EventStore()
    adapter = EphemeralTargetResetToolAdapter(
        UnderlyingTools(),
        manager=manager,
        materialization=materialized,
        event_store=store,
        run_id="run-adapter-reset",
        root_agent_instance_id="root-ephemeral",
    )
    reset_capability = {
        item.capability_id for item in adapter.capabilities_for_task(task)
    }
    assert "target.lifecycle.reset" in reset_capability

    observation = adapter.execute(
        "run-adapter-reset",
        1,
        SimpleNamespace(tool_id="target.lifecycle.reset", arguments={}),
        task,
    )

    assert observation.kind == "target_reset"
    assert observation.status == "ok"
    assert observation.payload["generation"] == 2
    assert observation.payload["cleanup_verified"] is True
    assert [item.event_type for item in store.records] == [
        RunEventType.TARGET_DISPOSED,
        RunEventType.TARGET_PROVISIONED,
    ]
    assert sum(1 for call in fake.calls if call[1] == "run") == 2


def test_ephemeral_reset_failure_blocks_target_actions_until_retry() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    task = _task().model_copy(update={"agent_instance_id": "root-ephemeral"})
    materialized = manager.materialize(
        run_id="run-adapter-reset-failure",
        task=task,
        environment=_environment(),
    )
    tools = _RecordingTools(_adapter_capabilities())
    store = _RecordingEventStore()
    adapter = EphemeralTargetResetToolAdapter(
        tools,
        manager=manager,
        materialization=materialized,
        event_store=store,
        run_id="run-adapter-reset-failure",
        root_agent_instance_id="root-ephemeral",
    )
    fake.fail_next_run = "simulated target startup failure"

    failed = adapter.execute(
        "run-adapter-reset-failure",
        1,
        SimpleNamespace(tool_id="target.lifecycle.reset", arguments={}),
        task,
    )

    assert failed.kind == "target_reset"
    assert failed.status == "error"
    assert failed.error_code is ActionErrorCode.TRANSPORT_ERROR
    assert failed.payload["target_state"] == "unhealthy"
    assert failed.payload["cleanup_verified"] is False
    assert "blocked until target.lifecycle.reset succeeds" in failed.summary

    blocked = adapter.execute(
        "run-adapter-reset-failure",
        2,
        SimpleNamespace(tool_id="python.execute", arguments={"script": "scan"}),
        task,
    )

    assert blocked.kind == "target_unavailable"
    assert blocked.status == "blocked"
    assert blocked.payload["required_action"] == "target.lifecycle.reset"
    assert blocked.payload["blocked_capability"] == "python.execute"
    assert tools.calls == []

    local = adapter.execute(
        "run-adapter-reset-failure",
        3,
        SimpleNamespace(tool_id="artifact.read", arguments={"artifact_id": "a1"}),
        task,
    )

    assert local.status == "ok"
    assert tools.calls == [("artifact.read", materialized.task.target)]

    retried = adapter.execute(
        "run-adapter-reset-failure",
        4,
        SimpleNamespace(tool_id="target.lifecycle.reset", arguments={}),
        task,
    )

    assert retried.kind == "target_reset"
    assert retried.status == "ok"
    assert retried.payload["generation"] == 2
    assert retried.payload["cleanup_verified"] is True

    resumed_action = adapter.execute(
        "run-adapter-reset-failure",
        5,
        SimpleNamespace(tool_id="python.execute", arguments={"script": "solve"}),
        task,
    )

    assert resumed_action.status == "ok"
    assert tools.calls[-1] == ("python.execute", retried.target)


def test_ephemeral_dead_container_is_repaired_before_target_action() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    task = _task().model_copy(update={"agent_instance_id": "root-ephemeral"})
    materialized = manager.materialize(
        run_id="run-health-probe",
        task=task,
        environment=_environment(),
    )
    tools = _RecordingTools(_adapter_capabilities())
    adapter = EphemeralTargetResetToolAdapter(
        tools,
        manager=manager,
        materialization=materialized,
        event_store=_RecordingEventStore(),
        run_id="run-health-probe",
        root_agent_instance_id="root-ephemeral",
    )
    fake.containers[materialized.handle["container_name"]]["State"]["Running"] = False
    stopped = manager.probe_health(run_id="run-health-probe", task=materialized.task)
    assert stopped["healthy"] is False
    assert stopped["running"] is False
    assert stopped["reason"] == "target container is not running"
    fake.containers.clear()

    repaired = adapter.execute(
        "run-health-probe",
        1,
        SimpleNamespace(tool_id="python.execute", arguments={"script": "scan"}),
        task,
    )

    assert repaired.kind == "target_reset"
    assert repaired.status == "ok"
    assert repaired.payload["trigger"] == "platform_health_probe"
    assert repaired.payload["health_probe"]["healthy"] is False
    assert "missing" in repaired.payload["health_probe"]["reason"]
    assert repaired.payload["generation"] == 2
    assert tools.calls == []

    executed = adapter.execute(
        "run-health-probe",
        2,
        SimpleNamespace(tool_id="python.execute", arguments={"script": "solve"}),
        task,
    )

    assert executed.status == "ok"
    assert tools.calls == [("python.execute", repaired.target)]


def test_ephemeral_reset_recovers_when_target_container_is_already_gone() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    materialized = manager.materialize(
        run_id="run-reset-missing",
        task=_task(),
        environment=_environment(),
    )
    fake.containers.clear()

    reset = manager.reset(
        run_id="run-reset-missing",
        task=materialized.task,
        environment=materialized.environment,
    )

    assert reset.cleanup_proof["cleanup_verified"] is True
    assert reset.materialization.handle is not None
    assert reset.materialization.handle["generation"] == 2
    assert fake.containers[reset.materialization.handle["container_name"]]["State"][
        "Running"
    ] is True


def test_ephemeral_target_rejects_unverified_isolation_or_caller_target() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    non_isolated = _environment().model_copy(
        update={"kind": ExecutionEnvironmentKind.LOCAL_VM}
    )
    with pytest.raises(TargetLifecycleError, match="container execution environment"):
        manager.materialize(
            run_id="run-bad-env",
            task=_task(),
            environment=non_isolated,
        )
    with pytest.raises(TargetLifecycleError, match="caller-supplied target"):
        manager.materialize(
            run_id="run-bad-target",
            task=_task(target="http://attacker.invalid"),
            environment=_environment(),
        )


def test_ephemeral_target_refuses_container_that_violates_isolation() -> None:
    fake = FakeDocker()
    fake.insecure_container = True
    manager = _manager(fake)
    with pytest.raises(TargetLifecycleError, match="read-only"):
        manager.materialize(
            run_id="run-insecure",
            task=_task(),
            environment=_environment(),
        )
    assert not fake.containers
    assert not fake.networks


def test_ephemeral_challenge_target_can_opt_into_writable_container_layer() -> None:
    fake = FakeDocker()
    manager = _manager(fake)

    materialized = manager.materialize(
        run_id="run-writable-root",
        task=_task(writable_root=True),
        environment=_environment(),
    )

    assert materialized.provisioned is True
    run_call = next(call for call in fake.calls if call[1] == "run")
    assert "--read-only" not in run_call
    assert run_call[run_call.index("--cap-drop") + 1] == "ALL"
    assert "-v" not in run_call and "--volume" not in run_call
    assert not any("docker.sock" in item for item in run_call)
    proof = manager.dispose(run_id="run-writable-root", task=materialized.task)
    assert proof is not None and proof["cleanup_verified"] is True


def test_ephemeral_target_allows_only_declared_safe_capabilities() -> None:
    fake = FakeDocker()
    manager = _manager(fake)
    spec = ManagedTargetSpec(
        image="netsec/example-target:test",
        container_port=8080,
        cap_add=("SETUID", "SETGID"),
    )
    task = _task().model_copy(
        update={"metadata": {"managed_target": spec.model_dump(mode="json")}}
    )
    materialized = manager.materialize(
        run_id="run-caps",
        task=task,
        environment=_environment(),
    )
    run_call = next(call for call in fake.calls if call[1] == "run")
    assert run_call.count("--cap-add") == 2
    assert "SETUID" in run_call and "SETGID" in run_call
    assert materialized.handle is not None
    manager.dispose(run_id="run-caps", task=materialized.task)
    with pytest.raises(ValueError, match="not allowed"):
        ManagedTargetSpec(
            image="netsec/example-target:test",
            container_port=8080,
            cap_add=("SYS_ADMIN",),
        )
