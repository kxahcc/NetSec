from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
]

from agent.runtime import build_domain_pack_registry  # noqa: E402
from agent.tools.remote_python_runtime import (  # noqa: E402
    RESULT_MARKER,
    SCHEMA_VERSION,
    RemotePythonRuntimeProvider,
    decode_transport_value,
    encode_transport_value,
)
from netsec_execution_service import (  # noqa: E402
    remote_python_runtime_binary,
    validate_runtime_v3_environment_profile,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


class _RemoteProviderRunner:
    def __init__(self, response: dict) -> None:
        self.remote_workspace = "/srv/netsec/workspace"
        self.response = response
        self.calls: list[dict] = []

    def run(
        self,
        argv,
        *,
        cwd=None,
        env=None,
        input_text=None,
    ):
        self.calls.append(
            {
                "argv": list(argv),
                "cwd": cwd,
                "env": dict(env or {}),
                "input": json.loads(input_text or "{}"),
            }
        )
        return SimpleNamespace(
            exit_code=0,
            stdout=RESULT_MARKER
            + json.dumps(self.response, ensure_ascii=False, separators=(",", ":"))
            + "\n",
            stderr="",
        )


def test_remote_python_worker_profile_is_explicit_and_validated(tmp_path: Path) -> None:
    spec = validate_runtime_v3_environment_profile(
        {
            "kind": "hybrid",
            "environment_id": "remote-kali-vm",
            "supports_shell": True,
            "supports_persistent_workspace": True,
            "limits": {
                "available_providers": [
                    "internal_service",
                    "native_process",
                    "python_runtime",
                ],
                "remote_shell": {
                    "host": "10.0.0.10",
                    "user": "kali",
                    "known_hosts_file": str(tmp_path / "known_hosts"),
                    "remote_workspace": "/home/kali/netsec",
                    "capability_worker": True,
                    "python_binary": "/home/kali/netsec/.venv/bin/python",
                },
            },
        },
        profile_name="remote-kali",
    )

    assert remote_python_runtime_binary(spec) == "/home/kali/netsec/.venv/bin/python"

    without_worker = validate_runtime_v3_environment_profile(
        {
            "kind": "hybrid",
            "limits": {
                "remote_shell": {
                    "host": "10.0.0.10",
                    "known_hosts_file": str(tmp_path / "known_hosts"),
                }
            },
        }
    )
    assert remote_python_runtime_binary(without_worker) == ""

    with pytest.raises(ValueError, match="capability_worker must be boolean"):
        validate_runtime_v3_environment_profile(
            {
                "kind": "hybrid",
                "limits": {
                    "remote_shell": {
                        "host": "10.0.0.10",
                        "known_hosts_file": str(tmp_path / "known_hosts"),
                        "capability_worker": "yes",
                    }
                },
            }
        )


def test_remote_python_provider_transports_typed_observation_without_host_fallback(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = _RemoteProviderRunner(
        {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "result": encode_transport_value(
                {
                    "kind": "source_file",
                    "status": "ok",
                    "summary": "read remotely",
                    "payload": {"body": b"remote-bytes"},
                }
            ),
        }
    )
    provider = RemotePythonRuntimeProvider(
        runner=runner,
        workspace=workspace,
        python_binary="/remote/.venv/bin/python",
        capability_id="whitebox.file.read",
    )
    task = TaskSpec(
        task_id="remote-worker-task",
        objective="Read a workspace file in the remote VM.",
        capability_packs=("exec-whitebox",),
    )

    result = provider({"path": "input.txt"}, task, CapabilityProviderKind.PYTHON_RUNTIME)

    assert result["status"] == "ok"
    assert result["payload"]["body"] == b"remote-bytes"
    assert runner.calls[0]["argv"] == [
        "/remote/.venv/bin/python",
        "-m",
        "agent.tools.remote_capability_worker",
    ]
    assert runner.calls[0]["cwd"] == str(workspace)
    assert runner.calls[0]["input"]["capability_id"] == "whitebox.file.read"
    assert runner.calls[0]["input"]["arguments"] == {"path": "input.txt"}


def test_remote_workspace_python_handler_executes_through_configured_runner(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = _RemoteProviderRunner(
        {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "result": encode_transport_value(
                {
                    "kind": "source_file",
                    "status": "ok",
                    "summary": "remote read",
                    "payload": {"body": b"from-remote-vm"},
                }
            ),
        }
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="remote-python-worker",
        kind=ExecutionEnvironmentKind.HYBRID,
        supports_shell=True,
        supports_persistent_workspace=True,
        limits={
            "available_providers": ["internal_service", "native_process", "python_runtime"],
            "remote_shell": {
                "host": "10.0.0.10",
                "known_hosts_file": str(tmp_path / "known_hosts"),
                "capability_worker": True,
                "python_binary": "/remote/python",
            },
        },
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
        workspace_runtime_local=False,
        remote_python_binary="/remote/python",
    )
    task = TaskSpec(
        task_id="remote-registry-task",
        objective="Read a workspace file through the remote provider.",
        capability_packs=("exec-whitebox",),
    )

    observation = registry.execute(
        run_id="remote-run",
        step=1,
        task=task,
        environment=environment,
        capability_id="whitebox.file.read",
        arguments={"path": "input.txt"},
    )

    assert observation.status == "ok"
    assert observation.payload["body"] == b"from-remote-vm"
    assert runner.calls


def test_remote_capability_worker_executes_provider_in_current_remote_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("hello from worker\n", encoding="utf-8")
    task = TaskSpec(
        task_id="worker-task",
        objective="Read a workspace file.",
        capability_packs=("exec-whitebox",),
    )
    request = {
        "schema_version": SCHEMA_VERSION,
        "capability_id": "whitebox.file.read",
        "arguments": {"path": "input.txt"},
        "task": encode_transport_value(task.model_dump(mode="json")),
    }
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT), str(ROOT / "packages" / "contracts"), env.get("PYTHONPATH", "")]
    )
    completed = subprocess.run(
        [sys.executable, "-m", "agent.tools.remote_capability_worker"],
        cwd=workspace,
        input=json.dumps(request),
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    marker = completed.stdout.rfind(RESULT_MARKER)
    assert marker >= 0
    envelope = json.loads(completed.stdout[marker + len(RESULT_MARKER) :].splitlines()[0])
    assert envelope["ok"] is True
    result = decode_transport_value(envelope["result"])
    assert result["status"] == "ok"
    assert result["payload"]["body"].replace(b"\r\n", b"\n") == b"hello from worker\n"
