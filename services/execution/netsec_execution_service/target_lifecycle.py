"""Platform-owned lifecycle for disposable Runtime V3 targets."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from netsec_runtime_v3_contracts import (
    ExecutionEnvironmentSpec,
    ManagedTargetSpec,
    TargetLifecycleMode,
    TaskSpec,
    execution_environment_isolation_reason,
)


@dataclass(frozen=True)
class DockerCommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class TargetMaterialization:
    task: TaskSpec
    environment: ExecutionEnvironmentSpec
    handle: dict[str, Any] | None = None
    provisioned: bool = False


@dataclass(frozen=True)
class TargetResetResult:
    """Verified fresh-container reset and its container cleanup proof."""

    materialization: TargetMaterialization
    cleanup_proof: dict[str, Any]


DockerCommandRunner = Callable[[Sequence[str], float], DockerCommandResult]
HealthProbe = Callable[[ManagedTargetSpec, str], bool]
DEFAULT_HEALTH_PROBE_IMAGE = "netsec-runtime-v3-sandbox:latest"
_NETWORK_PROBE_SCRIPT = """
import socket
import sys
from urllib import error, request
from urllib.parse import urlsplit

url = urlsplit(sys.argv[1])
host = url.hostname
port = url.port
if not host or not port:
    raise SystemExit(2)
if sys.argv[2] == "tcp":
    with socket.create_connection((host, port), timeout=1.0):
        pass
    raise SystemExit(0)
health = f"http://{host}:{port}{sys.argv[3]}"
try:
    with request.urlopen(health, timeout=1.5) as response:
        raise SystemExit(0 if response.status < 500 else 1)
except error.HTTPError as exc:
    raise SystemExit(0 if exc.code < 500 else 1)
""".strip()


class TargetLifecycleError(RuntimeError):
    """The platform could not prove safe provision, recovery or disposal."""


def _run_docker(argv: Sequence[str], timeout: float) -> DockerCommandResult:
    try:
        completed = subprocess.run(
            [str(item) for item in argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TargetLifecycleError(
            f"docker lifecycle command failed: {type(exc).__name__}: {exc}"
        ) from exc
    return DockerCommandResult(
        returncode=int(completed.returncode),
        stdout=str(completed.stdout or ""),
        stderr=str(completed.stderr or ""),
    )


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _default_health_probe(spec: ManagedTargetSpec, target: str) -> bool:
    parsed = target.split("://", 1)[-1]
    host_port = parsed.split("/", 1)[0]
    host, _, raw_port = host_port.rpartition(":")
    if not host or not raw_port.isdigit():
        return False
    port = int(raw_port)
    if spec.protocol == "tcp":
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            return False
    url = f"http://{host}:{port}{spec.health_path}"
    try:
        with urllib_request.urlopen(url, timeout=1.5) as response:  # noqa: S310
            return int(getattr(response, "status", 200)) < 500
    except urllib_error.HTTPError as exc:
        return int(exc.code) < 500
    except (OSError, ValueError, urllib_error.URLError):
        return False


class DockerEphemeralTargetManager:
    """Provision, recover, reset and dispose isolated Docker challenge targets.

    No host directory or Docker socket is mounted into the target. The target
    is attached only to an internal per-Run network and is verified after start
    from Docker's inspected configuration before its endpoint is exposed to the
    Runtime. Disposal is not claimed until both container and network are
    observed absent.
    """

    def __init__(
        self,
        *,
        command_runner: DockerCommandRunner | None = None,
        health_probe: HealthProbe | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        which: Callable[[str], str | None] = shutil.which,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._run = command_runner or _run_docker
        self._probe = health_probe or _default_health_probe
        self._sleep = sleeper
        self._which = which
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._latest_handles: dict[str, dict[str, Any]] = {}
        self._probe_is_default = health_probe is None

    def materialize(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
        allow_reprovision: bool = False,
        minimum_generation: int = 0,
    ) -> TargetMaterialization:
        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return TargetMaterialization(task=task, environment=environment)
        reason = execution_environment_isolation_reason(environment)
        if reason:
            raise TargetLifecycleError(reason)
        if task.environment_id and environment.environment_id != task.environment_id:
            raise TargetLifecycleError(
                "ephemeral target execution environment does not match adapter environment_id"
            )
        raw_spec = task.metadata.get("managed_target")
        if not isinstance(raw_spec, Mapping):
            raise TargetLifecycleError(
                "ephemeral target has no managed_target provisioner contract"
            )
        try:
            spec = ManagedTargetSpec.model_validate(raw_spec)
        except ValueError as exc:
            raise TargetLifecycleError(f"invalid managed target contract: {exc}") from exc
        engine = str(spec.runtime).strip()
        if not self._which(engine):
            raise TargetLifecycleError(
                f"isolated target runtime {engine!r} is unavailable"
            )
        signature = hashlib.sha256(
            _canonical(
                {
                    "run_id": run_id,
                    "adapter_id": task.adapter_id,
                    "target_spec": spec.model_dump(mode="json"),
                }
            ).encode("utf-8")
        ).hexdigest()
        names = self._names(run_id, task.adapter_id)
        generation_floor = max(0, int(minimum_generation))
        existing_handle = task.metadata.get("target_lifecycle_handle")
        if isinstance(existing_handle, Mapping):
            handle = dict(existing_handle)
            self._verify_handle(handle, signature=signature, names=names)
            stored_generation = self._handle_generation(handle)
            info = self._inspect_container(engine, names[0])
            if info is None:
                if not allow_reprovision:
                    raise TargetLifecycleError(
                        "paused ephemeral target container is missing; resume is unsafe"
                    )
                disposed = self.dispose(run_id=run_id, task=task)
                if not isinstance(disposed, Mapping) or disposed.get(
                    "cleanup_verified"
                ) is not True:
                    raise TargetLifecycleError(
                        "previous ephemeral target cleanup is not verified; "
                        "resume is unsafe"
                    )
                next_generation = max(stored_generation, generation_floor) + 1
                handle = self._provision(
                    engine=engine,
                    spec=spec,
                    run_id=run_id,
                    task=task,
                    names=names,
                    signature=signature,
                    generation=next_generation,
                )
                updated_environment = self._environment_with_network(
                    environment,
                    names[1],
                )
                return TargetMaterialization(
                    task=self._task_with_handle(
                        task,
                        handle,
                        updated_environment,
                    ),
                    environment=updated_environment,
                    handle=handle,
                    provisioned=True,
                )
            container_generation = self._container_generation(info)
            if container_generation < max(stored_generation, generation_floor):
                raise TargetLifecycleError(
                    "ephemeral target generation moved backwards; resume is unsafe"
                )
            self._verify_container_runtime(
                info,
                run_id=run_id,
                network_name=names[1],
                expected_signature=signature,
                expected_readonly_root=not spec.writable_root,
                expected_cap_add=spec.cap_add,
                expected_generation=container_generation,
            )
            actual_target = self._target_address(info, names[1], spec)
            if container_generation == stored_generation and actual_target != str(
                handle.get("target") or ""
            ):
                raise TargetLifecycleError(
                    "ephemeral target address changed; resuming this Run is unsafe"
                )
            if container_generation > stored_generation:
                if not allow_reprovision:
                    raise TargetLifecycleError(
                        "ephemeral target generation changed; resuming this Run is unsafe"
                    )
                network = self._inspect_network(engine, names[1])
                if network is None:
                    raise TargetLifecycleError(
                        "newer ephemeral target network is missing; resume is unsafe"
                    )
                self._verify_network(network, run_id=run_id)
                handle = self._container_handle(
                    info,
                    engine=engine,
                    spec=spec,
                    run_id=run_id,
                    adapter_id=task.adapter_id,
                    names=names,
                    signature=signature,
                    generation=container_generation,
                    recovered=True,
                )
                updated_environment = self._environment_with_network(
                    environment,
                    names[1],
                )
                return TargetMaterialization(
                    task=self._task_with_handle(
                        task,
                        handle,
                        updated_environment,
                    ),
                    environment=updated_environment,
                    handle=handle,
                    provisioned=False,
                )
            network = self._inspect_network(engine, names[1])
            if network is None:
                raise TargetLifecycleError(
                    "paused ephemeral target network is missing; resume is unsafe"
                )
            self._verify_network(network, run_id=run_id)
            updated_environment = self._environment_with_network(
                environment,
                names[1],
            )
            return TargetMaterialization(
                task=self._task_with_handle(task, handle, updated_environment),
                environment=updated_environment,
                handle=handle,
                provisioned=False,
            )
        if task.target.strip():
            raise TargetLifecycleError(
                "caller-supplied target cannot override an ephemeral platform target"
            )
        recovered = self._recover_existing(
            engine=engine,
            spec=spec,
            run_id=run_id,
            names=names,
            signature=signature,
            minimum_generation=generation_floor,
        )
        if recovered is not None:
            handle = recovered
            updated_environment = self._environment_with_network(
                environment,
                names[1],
            )
            return TargetMaterialization(
                task=self._task_with_handle(task, handle, updated_environment),
                environment=updated_environment,
                handle=handle,
                provisioned=False,
            )
        if generation_floor > 0 and not allow_reprovision:
            raise TargetLifecycleError(
                "prior ephemeral target generation requires verified reprovision; "
                "resume is unsafe"
            )
        handle = self._provision(
            engine=engine,
            spec=spec,
            run_id=run_id,
            task=task,
            names=names,
            signature=signature,
            generation=max(1, generation_floor + 1),
        )
        updated_environment = self._environment_with_network(environment, names[1])
        return TargetMaterialization(
            task=self._task_with_handle(task, handle, updated_environment),
            environment=updated_environment,
            handle=handle,
            provisioned=True,
        )

    def reset(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        environment: ExecutionEnvironmentSpec,
    ) -> TargetResetResult:
        spec = ManagedTargetSpec.model_validate(task.metadata["managed_target"])
        names = self._names(run_id, task.adapter_id)
        signature = hashlib.sha256(
            _canonical(
                {
                    "run_id": run_id,
                    "adapter_id": task.adapter_id,
                    "target_spec": spec.model_dump(mode="json"),
                }
            ).encode("utf-8")
        ).hexdigest()
        base_task = task
        base_environment = environment
        raw_handle = task.metadata.get("target_lifecycle_handle")
        if isinstance(raw_handle, Mapping):
            handle = dict(raw_handle)
            self._verify_handle(handle, signature=signature, names=names)
            cached = self._latest_handles.get(run_id)
            if isinstance(cached, Mapping) and self._handle_generation(
                cached
            ) > self._handle_generation(handle):
                handle = dict(cached)
        else:
            materialized = self.materialize(
                run_id=run_id,
                task=task,
                environment=environment,
            )
            handle = dict(materialized.handle or {})
            if not handle:
                raise TargetLifecycleError("task has no ephemeral target to reset")
            base_task = materialized.task
            base_environment = materialized.environment
        engine = str(handle.get("engine") or spec.runtime)
        proof = self.dispose(
            run_id=run_id,
            task=base_task,
            preserve_network=True,
        )
        if not isinstance(proof, Mapping) or proof.get("cleanup_verified") is not True:
            raise TargetLifecycleError(
                "ephemeral target reset blocked: old container cleanup is unverified"
            )
        next_generation = self._handle_generation(handle) + 1
        fresh_handle = self._provision(
            engine=engine,
            spec=spec,
            run_id=run_id,
            task=base_task,
            names=names,
            signature=signature,
            generation=next_generation,
        )
        updated_environment = self._environment_with_network(
            base_environment,
            names[1],
        )
        fresh_task = self._task_with_handle(
            base_task,
            fresh_handle,
            updated_environment,
        )
        return TargetResetResult(
            materialization=TargetMaterialization(
                task=fresh_task,
                environment=updated_environment,
                handle=fresh_handle,
                provisioned=True,
            ),
            cleanup_proof=dict(proof),
        )

    def dispose(
        self,
        *,
        run_id: str,
        task: TaskSpec | None,
        preserve_network: bool = False,
    ) -> dict[str, Any] | None:
        if task is None or task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return None
        raw_handle = task.metadata.get("target_lifecycle_handle")
        handle = dict(raw_handle) if isinstance(raw_handle, Mapping) else {}
        cached = self._latest_handles.get(run_id)
        if isinstance(cached, Mapping) and self._handle_generation(
            cached
        ) >= self._handle_generation(handle):
            handle = dict(cached)
        names = self._names(run_id, task.adapter_id)
        engine = str(handle.get("engine") or "docker")
        container_name = str(handle.get("container_name") or names[0])
        network_name = str(handle.get("network_name") or names[1])
        errors: list[str] = []
        network_info: Mapping[str, Any] | None = None
        run_network_preserved = False
        container_absent = False
        remove_container = DockerCommandResult(
            returncode=1,
            stderr="container cleanup was not attempted",
        )
        for cleanup_round in range(3):
            remove_container = self._kill_and_remove(
                engine,
                container_name,
                timeout=30.0,
            )
            try:
                container_absent = (
                    self._inspect_container(engine, container_name) is None
                )
            except Exception as exc:  # noqa: BLE001 - unreadable state is not absence
                container_absent = False
                errors.append(
                    f"container verification: {type(exc).__name__}: {exc}"
                )
            if container_absent:
                break
            if cleanup_round < 2:
                self._sleep(1.0 * (cleanup_round + 1))
        if not container_absent and remove_container.returncode != 0:
            errors.append(
                f"container remove: {remove_container.stderr.strip()[:300]}"
            )
        if preserve_network:
            try:
                network_present = self._inspect_network(engine, network_name) is not None
            except Exception as exc:  # noqa: BLE001 - unreadable state is not verified
                network_present = False
                errors.append(f"network verification: {type(exc).__name__}: {exc}")
            if not network_present:
                errors.append("preserved internal network is unavailable for reset")
            network_absent = False
        else:
            remove_network = self._remove_resource(
                [engine, "network", "rm", network_name],
                timeout=15.0,
                attempts=3,
            )
            if remove_network.returncode != 0:
                errors.append(
                    f"network remove: {remove_network.stderr.strip()[:300]}"
                )
            try:
                network_info = self._inspect_network(engine, network_name)
                network_absent = network_info is None
            except Exception as exc:  # noqa: BLE001 - unreadable state is not absence
                network_absent = False
                errors.append(f"network verification: {type(exc).__name__}: {exc}")
        if not preserve_network and container_absent and network_info is not None:
            try:
                self._verify_network(network_info, run_id=run_id)
                run_network_preserved = True
                errors = [
                    item
                    for item in errors
                    if not item.startswith("network remove:")
                ]
            except Exception as exc:  # noqa: BLE001 - foreign network blocks cleanup
                errors.append(
                    f"network ownership verification: {type(exc).__name__}: {exc}"
                )
        if not container_absent and errors:
            errors.append("container still present after disposal attempt")
        if not preserve_network and not network_absent and not run_network_preserved:
            errors.append("network still present after disposal attempt")
        cleanup_verified = bool(
            container_absent
            and (preserve_network or network_absent or run_network_preserved)
        )
        return {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "lifecycle": TargetLifecycleMode.EPHEMERAL.value,
            "owner": "platform",
            "generation": self._handle_generation(handle),
            "runtime": spec_runtime(handle),
            "run_id": run_id,
            "adapter_id": task.adapter_id,
            "container_name": container_name,
            "network_name": network_name,
            "container_absent": container_absent,
            "network_absent": network_absent,
            "network_preserved": bool(preserve_network or run_network_preserved),
            "network_cleanup_deferred": bool(
                run_network_preserved and not preserve_network
            ),
            "cleanup_verified": cleanup_verified,
            "errors": errors,
            "summary": (
                "platform disposed ephemeral target and verified container/network absence"
                if cleanup_verified and network_absent
                else "platform removed the ephemeral target container and retained its isolated network for reset"
                if cleanup_verified and preserve_network
                else "platform removed the ephemeral target container and deferred isolated network cleanup while Run-owned endpoints remain"
                if cleanup_verified
                else "platform target disposal could not be verified"
            ),
            "at": self._clock().isoformat(),
        }

    def probe_health(self, *, run_id: str, task: TaskSpec) -> dict[str, Any]:
        """Inspect the current isolated container without touching its port."""

        if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
            return {
                "healthy": True,
                "reason": "target is not platform-ephemeral",
                "container_present": False,
                "running": False,
                "generation": 0,
            }
        raw_handle = task.metadata.get("target_lifecycle_handle")
        handle = dict(raw_handle) if isinstance(raw_handle, Mapping) else {}
        cached = self._latest_handles.get(run_id)
        if isinstance(cached, Mapping):
            try:
                if self._handle_generation(cached) >= self._handle_generation(handle):
                    handle = dict(cached)
            except TargetLifecycleError:
                pass
        if not handle:
            return {
                "healthy": False,
                "reason": "target lifecycle handle is missing",
                "container_present": False,
                "running": False,
                "generation": 0,
            }
        try:
            generation = self._handle_generation(handle)
        except TargetLifecycleError as exc:
            return {
                "healthy": False,
                "reason": str(exc),
                "container_present": False,
                "running": False,
                "generation": 0,
            }
        names = self._names(run_id, task.adapter_id)
        engine = str(handle.get("engine") or "docker")
        container_name = str(handle.get("container_name") or names[0])
        try:
            info = self._inspect_container(engine, container_name)
        except Exception as exc:  # noqa: BLE001 - unreadable state is unhealthy
            return {
                "healthy": False,
                "reason": f"target health inspection failed: {type(exc).__name__}: {exc}",
                "container_present": False,
                "running": False,
                "generation": generation,
            }
        if info is None:
            return {
                "healthy": False,
                "reason": "target container is missing",
                "container_present": False,
                "running": False,
                "generation": generation,
            }
        labels = self._labels(info)
        if labels.get("netsec.v3.run_id") != run_id:
            return {
                "healthy": False,
                "reason": "target container belongs to another Run",
                "container_present": True,
                "running": False,
                "generation": generation,
            }
        try:
            container_generation = self._container_generation(info)
        except TargetLifecycleError as exc:
            return {
                "healthy": False,
                "reason": str(exc),
                "container_present": True,
                "running": False,
                "generation": generation,
            }
        if container_generation != generation:
            return {
                "healthy": False,
                "reason": (
                    "target container generation does not match the active "
                    f"handle ({container_generation} != {generation})"
                ),
                "container_present": True,
                "running": False,
                "generation": generation,
            }
        state = info.get("State") if isinstance(info.get("State"), Mapping) else {}
        running = state.get("Running") is True
        return {
            "healthy": running,
            "reason": "target container is running" if running else "target container is not running",
            "container_present": True,
            "running": running,
            "generation": generation,
        }

    def _names(self, run_id: str, adapter_id: str) -> tuple[str, str]:
        digest = hashlib.sha256(
            f"{run_id}|{adapter_id}".encode("utf-8")
        ).hexdigest()[:20]
        return f"netsec-v3-target-{digest}", f"netsec-v3-net-{digest}"

    def _provision(
        self,
        *,
        engine: str,
        spec: ManagedTargetSpec,
        run_id: str,
        task: TaskSpec,
        names: tuple[str, str],
        signature: str,
        generation: int,
    ) -> dict[str, Any]:
        container_name, network_name = names
        if self._inspect_container(engine, container_name) is not None:
            raise TargetLifecycleError(
                f"conflicting non-matching container already exists: {container_name}"
            )
        image = self._run([engine, "image", "inspect", spec.image], 30.0)
        if image.returncode != 0:
            raise TargetLifecycleError(
                f"isolated target image is unavailable: {spec.image}"
            )
        self._ensure_network(engine, run_id=run_id, network_name=network_name)
        command = [
            engine,
            "run",
            "-d",
            "--name",
            container_name,
            "--label",
            f"netsec.v3.run_id={run_id}",
            "--label",
            "netsec.v3.target_lifecycle=ephemeral",
            "--label",
            f"netsec.v3.adapter_id={task.adapter_id}",
            "--label",
            f"netsec.v3.target_spec_sha256={signature}",
            "--label",
            f"netsec.v3.target_generation={generation}",
            "--network",
            network_name,
        ]
        command.extend(("--cap-drop", "ALL"))
        for cap in spec.cap_add:
            command.extend(("--cap-add", cap))
        command.extend(
            (
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                str(spec.pids_limit),
                "--memory",
                spec.memory,
                "--cpus",
                spec.cpus,
                "--tmpfs",
                f"/tmp:rw,noexec,nosuid,nodev,size={spec.tmpfs_size}",
            )
        )
        if not spec.writable_root:
            command.append("--read-only")
        if spec.user.strip():
            command.extend(("--user", spec.user.strip()))
        for key in sorted(spec.environment):
            command.extend(("-e", f"{key}={spec.environment[key]}"))
        command.append(spec.image)
        command.extend(spec.command)
        inspected: Mapping[str, Any] | None = None
        try:
            started = self._run(
                command,
                min(30.0, float(spec.startup_timeout_seconds + 30)),
            )
        except TargetLifecycleError:
            # Docker Desktop can occasionally keep the detached `docker run`
            # CLI waiting after the daemon has already started the container.
            # Adopt only a running deterministic container; the full runtime
            # signature verification below still gates every security field.
            inspected = self._wait_for_detached_start(
                engine,
                container_name,
                timeout_seconds=min(60.0, float(spec.startup_timeout_seconds)),
            )
            if inspected is None:
                self._cleanup_names(engine, container_name, network_name)
                raise
        else:
            if started.returncode != 0:
                self._cleanup_names(engine, container_name, network_name)
                raise TargetLifecycleError(
                    f"target container failed to start: {started.stderr.strip()[:500]}"
                )
        info = inspected or self._inspect_container(engine, container_name)
        if info is None:
            self._cleanup_names(engine, container_name, network_name)
            raise TargetLifecycleError("started target container vanished before verification")
        try:
            self._verify_container_runtime(
                info,
                run_id=run_id,
                network_name=network_name,
                expected_signature=signature,
                expected_readonly_root=not spec.writable_root,
                expected_cap_add=spec.cap_add,
                expected_generation=generation,
            )
            handle = self._container_handle(
                info,
                engine=engine,
                spec=spec,
                run_id=run_id,
                adapter_id=task.adapter_id,
                names=names,
                signature=signature,
                generation=generation,
            )
            if not self._wait_healthy(engine, handle, spec=spec):
                raise TargetLifecycleError("isolated target did not become healthy")
            self._latest_handles[run_id] = dict(handle)
            return handle
        except Exception:
            self._cleanup_names(engine, container_name, network_name)
            raise

    def _wait_for_detached_start(
        self,
        engine: str,
        container_name: str,
        *,
        timeout_seconds: float,
    ) -> Mapping[str, Any] | None:
        deadline = time.monotonic() + max(1.0, float(timeout_seconds))
        while time.monotonic() < deadline:
            try:
                info = self._inspect_container(engine, container_name)
            except TargetLifecycleError:
                info = None
            if (
                isinstance(info, Mapping)
                and isinstance(info.get("State"), Mapping)
                and info["State"].get("Running") is True
            ):
                return info
            remaining = deadline - time.monotonic()
            if remaining > 0:
                self._sleep(min(1.0, remaining))
        return None

    def _recover_existing(
        self,
        *,
        engine: str,
        spec: ManagedTargetSpec,
        run_id: str,
        names: tuple[str, str],
        signature: str,
        minimum_generation: int = 0,
    ) -> dict[str, Any] | None:
        container_name, network_name = names
        info = self._inspect_container(engine, container_name)
        if info is None:
            return None
        self._verify_container_runtime(
            info,
            run_id=run_id,
            network_name=network_name,
            expected_signature=signature,
            expected_readonly_root=not spec.writable_root,
            expected_cap_add=spec.cap_add,
        )
        network = self._inspect_network(engine, network_name)
        if network is None:
            raise TargetLifecycleError("recovered container is missing its internal network")
        self._verify_network(network, run_id=run_id)
        labels = self._labels(info)
        if labels.get("netsec.v3.target_lifecycle") != "ephemeral":
            raise TargetLifecycleError("existing container is not platform-ephemeral")
        container_generation = self._container_generation(info)
        if container_generation < max(1, minimum_generation):
            raise TargetLifecycleError(
                "existing ephemeral target generation is below the resume floor; "
                "resume is unsafe"
            )
        handle = self._container_handle(
            info,
            engine=engine,
            spec=spec,
            run_id=run_id,
            adapter_id=str(labels.get("netsec.v3.adapter_id") or ""),
            names=names,
            signature=signature,
            generation=container_generation,
            recovered=True,
        )
        if not self._wait_healthy(engine, handle, spec=spec):
            raise TargetLifecycleError("recovered ephemeral target is not healthy")
        return handle

    def _ensure_network(self, engine: str, *, run_id: str, network_name: str) -> None:
        last_error: TargetLifecycleError | None = None
        for attempt in range(3):
            existing = self._inspect_network(engine, network_name)
            if existing is not None:
                self._verify_network(existing, run_id=run_id)
                return
            try:
                created = self._run(
                    [
                        engine,
                        "network",
                        "create",
                        "--internal",
                        "--label",
                        f"netsec.v3.run_id={run_id}",
                        "--label",
                        "netsec.v3.target_lifecycle=ephemeral",
                        network_name,
                    ],
                    30.0,
                )
            except TargetLifecycleError as exc:
                last_error = exc
            else:
                if created.returncode != 0:
                    last_error = TargetLifecycleError(
                        "failed to create isolated target network: "
                        + created.stderr.strip()[:400]
                    )
            # As with detached container start, Docker Desktop may complete
            # the daemon mutation even when the CLI call times out. Inspect
            # briefly before deciding whether another create is required.
            for poll in range(5):
                verified = self._inspect_network(engine, network_name)
                if verified is not None:
                    self._verify_network(verified, run_id=run_id)
                    return
                if poll < 4:
                    self._sleep(0.5)
            if attempt < 2:
                self._sleep(1.0 * (attempt + 1))
        if last_error is not None:
            raise last_error
        raise TargetLifecycleError(
            "target network creation did not become visible after retries"
        )

    def _verify_network(self, info: Mapping[str, Any], *, run_id: str) -> None:
        labels = info.get("Labels") if isinstance(info.get("Labels"), Mapping) else {}
        if labels.get("netsec.v3.run_id") != run_id:
            raise TargetLifecycleError("target network belongs to another Run")
        if labels.get("netsec.v3.target_lifecycle") != "ephemeral":
            raise TargetLifecycleError("target network lacks platform lifecycle ownership")
        if info.get("Internal") is not True:
            raise TargetLifecycleError("target network must be Docker-internal")

    def _verify_container_runtime(
        self,
        info: Mapping[str, Any],
        *,
        run_id: str,
        network_name: str,
        expected_signature: str = "",
        expected_readonly_root: bool = True,
        expected_cap_add: tuple[str, ...] = (),
        expected_generation: int | None = None,
    ) -> None:
        labels = self._labels(info)
        if labels.get("netsec.v3.run_id") != run_id:
            raise TargetLifecycleError("target container belongs to another Run")
        if labels.get("netsec.v3.target_lifecycle") != "ephemeral":
            raise TargetLifecycleError("target container lacks platform lifecycle ownership")
        if expected_signature and labels.get("netsec.v3.target_spec_sha256") != expected_signature:
            raise TargetLifecycleError("target container does not match the frozen target spec")
        if expected_generation is not None:
            if self._container_generation(info) != expected_generation:
                raise TargetLifecycleError(
                    "target container generation does not match the materialized handle"
                )
        state = info.get("State") if isinstance(info.get("State"), Mapping) else {}
        if state.get("Running") is not True:
            raise TargetLifecycleError("target container is not running")
        host = info.get("HostConfig") if isinstance(info.get("HostConfig"), Mapping) else {}
        if host.get("Privileged") is True:
            raise TargetLifecycleError("privileged target containers are forbidden")
        if expected_readonly_root and host.get("ReadonlyRootfs") is not True:
            raise TargetLifecycleError("target container root filesystem must be read-only")
        cap_drop = {str(item).upper() for item in host.get("CapDrop") or ()}
        if "ALL" not in cap_drop:
            raise TargetLifecycleError("target container must drop ALL capabilities")
        cap_add = {
            str(item).upper().removeprefix("CAP_")
            for item in host.get("CapAdd") or ()
        }
        if cap_add != {
            str(item).upper().removeprefix("CAP_")
            for item in expected_cap_add
        }:
            raise TargetLifecycleError("target container capabilities do not match its contract")
        security_opts = {
            str(item).strip().lower() for item in host.get("SecurityOpt") or ()
        }
        if not any(item.startswith("no-new-privileges") for item in security_opts):
            raise TargetLifecycleError(
                "target container must enable no-new-privileges"
            )
        if host.get("PidMode") not in {None, ""}:
            raise TargetLifecycleError("target container cannot share host PID namespace")
        if str(host.get("NetworkMode") or "") != network_name:
            raise TargetLifecycleError("target container is not on its isolated Run network")
        mounts = info.get("Mounts") if isinstance(info.get("Mounts"), list) else []
        host_mounts = [
            item
            for item in mounts
            if isinstance(item, Mapping)
            and str(item.get("Type") or "").lower() not in {"tmpfs"}
        ]
        if host_mounts:
            raise TargetLifecycleError("target container must not mount host paths or volumes")
        networks = (
            info.get("NetworkSettings", {}).get("Networks", {})
            if isinstance(info.get("NetworkSettings"), Mapping)
            else {}
        )
        if not isinstance(networks, Mapping) or set(networks) != {network_name}:
            raise TargetLifecycleError("target container must have exactly one isolated network")

    @staticmethod
    def _labels(info: Mapping[str, Any]) -> Mapping[str, Any]:
        config = info.get("Config") if isinstance(info.get("Config"), Mapping) else {}
        labels = config.get("Labels") if isinstance(config.get("Labels"), Mapping) else {}
        return labels

    @staticmethod
    def _target_address(
        info: Mapping[str, Any],
        network_name: str,
        spec: ManagedTargetSpec,
    ) -> str:
        settings = info.get("NetworkSettings") if isinstance(info.get("NetworkSettings"), Mapping) else {}
        networks = settings.get("Networks") if isinstance(settings.get("Networks"), Mapping) else {}
        network = networks.get(network_name) if isinstance(networks.get(network_name), Mapping) else {}
        ip = str(network.get("IPAddress") or "").strip()
        if not ip:
            raise TargetLifecycleError("isolated target container has no network address")
        scheme = "http" if spec.protocol == "http" else "tcp"
        return f"{scheme}://{ip}:{spec.container_port}"

    def _wait_healthy(
        self,
        engine: str,
        handle: Mapping[str, Any],
        *,
        spec: ManagedTargetSpec,
    ) -> bool:
        deadline = time.monotonic() + max(1, int(spec.startup_timeout_seconds))
        target = str(handle["target"])
        container_name = str(handle["container_name"])
        while time.monotonic() < deadline:
            info = self._inspect_container(engine, container_name)
            if info is None:
                return False
            state = info.get("State") if isinstance(info.get("State"), Mapping) else {}
            if state.get("Running") is not True:
                return False
            if self._probe(spec, target):
                return True
            if self._probe_is_default and self._probe_from_isolated_network(
                engine,
                handle,
                spec=spec,
            ):
                return True
            remaining = deadline - time.monotonic()
            if remaining > 0:
                self._sleep(min(0.5, remaining))
        return False

    def _probe_from_isolated_network(
        self,
        engine: str,
        handle: Mapping[str, Any],
        *,
        spec: ManagedTargetSpec,
    ) -> bool:
        container_name = str(handle.get("container_name") or "")
        network_name = str(handle.get("network_name") or "")
        target = str(handle.get("target") or "")
        if not container_name or not network_name or not target:
            return False
        probe_name = f"{container_name}-probe"
        command = [
            engine,
            "run",
            "--rm",
            "--pull=never",
            "--name",
            probe_name,
            "--network",
            network_name,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--pids-limit",
            "64",
            "--memory",
            "128m",
            "--cpus",
            "0.5",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--user",
            "65532:65532",
            DEFAULT_HEALTH_PROBE_IMAGE,
            "python",
            "-S",
            "-c",
            _NETWORK_PROBE_SCRIPT,
            target,
            spec.protocol,
            spec.health_path,
        ]
        result = self._safe_run(command, 15.0)
        if result.returncode != 0:
            # A foreground `docker run --rm` can time out just before the
            # container exits. Remove the deterministic probe name so a
            # timeout cannot accumulate helper containers across retries.
            self._kill_and_remove(engine, probe_name, timeout=10.0)
        return result.returncode == 0

    def _task_with_handle(
        self,
        task: TaskSpec,
        handle: Mapping[str, Any],
        environment: ExecutionEnvironmentSpec,
    ) -> TaskSpec:
        target = str(handle.get("target") or "")
        metadata = dict(task.metadata)
        metadata["scope_targets"] = [target]
        metadata["target_lifecycle_handle"] = dict(handle)
        metadata["target_lifecycle"] = TargetLifecycleMode.EPHEMERAL.value
        metadata["environment"] = environment.model_dump(mode="json")
        return task.model_copy(
            update={
                "target": target,
                "metadata": metadata,
                "target_lifecycle": TargetLifecycleMode.EPHEMERAL,
            }
        )

    @staticmethod
    def _environment_with_network(
        environment: ExecutionEnvironmentSpec,
        network_name: str,
    ) -> ExecutionEnvironmentSpec:
        limits = dict(environment.limits)
        container = dict(limits.get("container") or {})
        container["network_mode"] = network_name
        limits["container"] = container
        return environment.model_copy(
            update={
                "network_policy": "isolated_container",
                "filesystem_policy": "container_workspace",
                "limits": limits,
            }
        )

    @staticmethod
    def _verify_handle(
        handle: Mapping[str, Any],
        *,
        signature: str,
        names: tuple[str, str],
    ) -> None:
        if handle.get("lifecycle") != TargetLifecycleMode.EPHEMERAL.value:
            raise TargetLifecycleError("stored target handle is not ephemeral")
        if handle.get("owner") != "platform":
            raise TargetLifecycleError("stored target handle is not platform-owned")
        if handle.get("spec_sha256") != signature:
            raise TargetLifecycleError("stored target handle does not match frozen target spec")
        if handle.get("container_name") != names[0] or handle.get("network_name") != names[1]:
            raise TargetLifecycleError("stored target handle identity does not match Run")

    @staticmethod
    def _handle_generation(handle: Mapping[str, Any]) -> int:
        raw = handle.get("generation", 1)
        try:
            generation = int(raw)
        except (TypeError, ValueError) as exc:
            raise TargetLifecycleError(
                "stored target handle has an invalid generation"
            ) from exc
        if generation < 1:
            raise TargetLifecycleError(
                "stored target handle has an invalid generation"
            )
        return generation

    @classmethod
    def _container_generation(cls, info: Mapping[str, Any]) -> int:
        raw = cls._labels(info).get("netsec.v3.target_generation", 1)
        try:
            generation = int(raw)
        except (TypeError, ValueError) as exc:
            raise TargetLifecycleError(
                "target container has an invalid generation label"
            ) from exc
        if generation < 1:
            raise TargetLifecycleError(
                "target container has an invalid generation label"
            )
        return generation

    def _container_handle(
        self,
        info: Mapping[str, Any],
        *,
        engine: str,
        spec: ManagedTargetSpec,
        run_id: str,
        adapter_id: str,
        names: tuple[str, str],
        signature: str,
        generation: int,
        recovered: bool = False,
    ) -> dict[str, Any]:
        container_name, network_name = names
        handle = {
            "schema_version": "netsec.runtime_v3_target_handle/1",
            "lifecycle": TargetLifecycleMode.EPHEMERAL.value,
            "owner": "platform",
            "engine": engine,
            "runtime": "docker",
            "run_id": run_id,
            "adapter_id": adapter_id,
            "container_name": container_name,
            "container_id": str(info.get("Id") or ""),
            "network_name": network_name,
            "target": self._target_address(info, network_name, spec),
            "container_port": spec.container_port,
            "protocol": spec.protocol,
            "health_path": spec.health_path,
            "spec_sha256": signature,
            "generation": generation,
            "provisioned_at": self._clock().isoformat(),
        }
        if recovered:
            handle["recovered"] = True
        return handle

    def _inspect_container(
        self,
        engine: str,
        name: str,
    ) -> Mapping[str, Any] | None:
        return self._inspect(engine, "container", name)

    def _inspect_network(
        self,
        engine: str,
        name: str,
    ) -> Mapping[str, Any] | None:
        return self._inspect(engine, "network", name)

    def _inspect(
        self,
        engine: str,
        kind: str,
        name: str,
    ) -> Mapping[str, Any] | None:
        result: DockerCommandResult | None = None
        last_error: TargetLifecycleError | None = None
        for attempt in range(3):
            try:
                result = self._run(
                    [engine, kind, "inspect", name],
                    15.0,
                )
                break
            except TargetLifecycleError as exc:
                last_error = exc
                if attempt < 2:
                    self._sleep(0.25 * (attempt + 1))
        if result is None:
            assert last_error is not None
            raise last_error
        if result.returncode != 0:
            return None
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise TargetLifecycleError(
                f"invalid docker {kind} inspect output"
            ) from exc
        if isinstance(payload, list) and payload and isinstance(payload[0], Mapping):
            return payload[0]
        if isinstance(payload, Mapping):
            return payload
        raise TargetLifecycleError(f"invalid docker {kind} inspect payload")

    def _cleanup_names(self, engine: str, container_name: str, network_name: str) -> None:
        # Separate stop and removal avoids Docker Desktop's combined
        # `rm -f` path hanging while a live challenge process ignores the
        # first termination signal. `_safe_run` keeps cleanup bounded when
        # the container is already absent or already stopped.
        self._kill_and_remove(engine, container_name, timeout=30.0)
        self._remove_resource(
            [engine, "network", "rm", network_name],
            timeout=15.0,
            attempts=3,
        )

    def _kill_and_remove(
        self,
        engine: str,
        container_name: str,
        *,
        timeout: float,
    ) -> DockerCommandResult:
        kill = self._safe_run(
            [engine, "kill", container_name],
            min(15.0, timeout),
        )
        removal = self._remove_resource(
            [engine, "rm", container_name],
            timeout=min(15.0, timeout),
            attempts=3,
        )
        if removal.returncode == 0:
            return removal
        if kill.returncode != 0:
            return DockerCommandResult(
                returncode=1,
                stdout=removal.stdout,
                stderr=(
                    f"container kill: {kill.stderr.strip()[:300]}; "
                    f"container remove: {removal.stderr.strip()[:300]}"
                ),
            )
        return removal

    def _remove_resource(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        attempts: int,
    ) -> DockerCommandResult:
        last = DockerCommandResult(returncode=1, stderr="remove was not attempted")
        for attempt in range(max(1, int(attempts))):
            last = self._safe_run(argv, timeout)
            if last.returncode == 0:
                return last
            detail = last.stderr.casefold()
            if "no such" in detail or "not found" in detail:
                return last
            if attempt + 1 < attempts:
                self._sleep(0.5 * (attempt + 1))
        return last

    def _safe_run(
        self,
        argv: Sequence[str],
        timeout: float,
    ) -> DockerCommandResult:
        try:
            return self._run(argv, timeout)
        except Exception as exc:  # noqa: BLE001 - cleanup commands report failures
            return DockerCommandResult(
                returncode=1,
                stderr=f"{type(exc).__name__}: {exc}",
            )


def spec_runtime(handle: Mapping[str, Any]) -> str:
    return str(handle.get("runtime") or "docker")
