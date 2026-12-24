#!/usr/bin/env python3
"""Run a real Docker isolation and disposable-target lifecycle probe.

This tool is intentionally separate from the offline unit gate: it requires a
POSIX Docker engine and a Go compiler. It builds a minimal static scratch image
locally and never pulls an image from a registry.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "execution"),
]

from agent.providers.providers import ContainerProcessRunner  # noqa: E402
from netsec_execution_service import DockerEphemeralTargetManager  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ManagedTargetSpec,
    OutcomeContract,
    OutcomeKind,
    TargetLifecycleMode,
    TaskSpec,
)


PROBE_SOURCE = r'''
package main

import (
  "encoding/json"
  "fmt"
  "io"
  "net"
  "net/http"
  "os"
  "time"
)

func main() {
  mode := "sandbox"
  if len(os.Args) > 1 { mode = os.Args[1] }
  if mode == "target" {
    http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
      w.Header().Set("Content-Type", "text/plain")
      w.WriteHeader(200)
      _, _ = w.Write([]byte("probe-target-ready"))
    })
    _ = http.ListenAndServe(":8080", nil)
    return
  }
  report := map[string]any{}
  _, dockerErr := os.Stat("/var/run/docker.sock")
  report["docker_socket_present"] = dockerErr == nil
  _, secretErr := os.Stat("/home/kali/netsec/runtime/secrets/model-provider.env")
  report["host_secret_path_present"] = secretErr == nil
  secret, hostEnvPresent := os.LookupEnv("DEEPSEEK_API_KEY")
  report["host_env_present"] = hostEnvPresent
  report["host_env_nonempty"] = secret != ""
  marker, workspaceErr := os.ReadFile("/workspace/probe.txt")
  report["workspace_read_ok"] = workspaceErr == nil
  report["workspace_marker"] = string(marker)
  report["root_write_failed"] = os.WriteFile("/root-write", []byte("x"), 0600) != nil
  report["tmp_write_ok"] = os.WriteFile("/tmp/runtime-write", []byte("x"), 0600) == nil
  conn, dialErr := net.DialTimeout("tcp", "1.1.1.1:53", 750*time.Millisecond)
  report["external_network_reachable"] = dialErr == nil
  if conn != nil { _ = conn.Close() }
  if len(os.Args) > 2 {
    client := http.Client{Timeout: 2 * time.Second}
    resp, err := client.Get(os.Args[2])
    report["target_reachable"] = err == nil
    if err == nil {
      body, _ := io.ReadAll(resp.Body)
      _ = resp.Body.Close()
      report["target_status"] = resp.StatusCode
      report["target_body"] = string(body)
    }
  }
  encoded, _ := json.Marshal(report)
  fmt.Println(string(encoded))
}
'''.strip() + "\n"


def _command(argv: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _build_image(engine: str, image: str, directory: Path) -> None:
    source = directory / "main.go"
    source.write_text(PROBE_SOURCE, encoding="utf-8")
    binary = directory / "probe"
    environment = {**os.environ, "CGO_ENABLED": "0"}
    built = subprocess.run(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(binary), str(source)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=environment,
    )
    if built.returncode != 0:
        raise RuntimeError(f"go build failed: {built.stderr[-1000:]}")
    (directory / "Dockerfile").write_text(
        'FROM scratch\nCOPY probe /probe\nCMD ["/probe", "target"]\n',
        encoding="utf-8",
    )
    image_build = _command([engine, "build", "--no-cache", "-q", "-t", image, str(directory)])
    if image_build.returncode != 0:
        raise RuntimeError(f"docker build failed: {image_build.stderr[-1000:]}")


def run_probe(*, engine: str, image: str) -> dict[str, Any]:
    if shutil.which(engine) is None:
        raise RuntimeError(f"container engine is unavailable: {engine}")
    if shutil.which("go") is None:
        raise RuntimeError("Go compiler is required to build the static probe image")
    os.environ["DEEPSEEK_API_KEY"] = "host-secret-must-not-leak"
    manager = DockerEphemeralTargetManager()
    temporary = Path(tempfile.mkdtemp(prefix="netsec-v3-docker-probe-"))
    workspace = temporary / "workspace"
    run_id = f"phase-b-proof-{os.getpid()}"
    materialized = None
    container_name = "netsec-phase-b-unused"
    result: dict[str, Any] = {}
    try:
        _build_image(engine, image, temporary)
        workspace.mkdir(parents=True, exist_ok=True)
        marker = workspace / "probe.txt"
        marker.write_text("phase-b-visible", encoding="utf-8")
        os.chmod(temporary, 0o755)
        os.chmod(workspace, 0o755)
        os.chmod(marker, 0o644)
        environment = ExecutionEnvironmentSpec(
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
                    "engine": engine,
                    "image": image,
                    "network_mode": "none",
                    "workspace_mount": "/workspace",
                    "env_allowlist": [],
                }
            },
        )
        offline_runner = ContainerProcessRunner(
            engine=engine,
            image=image,
            workspace=workspace,
            network_mode="none",
            user="65532:65532",
            env_allowlist=(),
            timeout_seconds=30,
        )
        offline_process = offline_runner.run(["/probe", "sandbox"])
        if offline_process.exit_code != 0:
            raise RuntimeError(offline_process.stderr[-1000:])
        offline = json.loads(offline_process.stdout.strip().splitlines()[-1])
        task = TaskSpec(
            task_id="task-phase-b-proof",
            objective="Verify isolated disposable target lifecycle.",
            task_type="ctf",
            adapter_id="phase-b-proof",
            environment_id="runtime-v3-isolated-container",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            outcome_contract=OutcomeContract(
                outcome_id="outcome-phase-b-proof",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            metadata={
                "managed_target": ManagedTargetSpec(
                    image=image,
                    container_port=8080,
                    command=("/probe", "target"),
                    startup_timeout_seconds=20,
                    user="65532:65532",
                ).model_dump(mode="json")
            },
        )
        materialized = manager.materialize(
            run_id=run_id,
            task=task,
            environment=environment,
        )
        if materialized.handle is None:
            raise RuntimeError("target manager did not return a handle")
        container_name = str(materialized.handle["container_name"])
        network_name = str(materialized.handle["network_name"])
        network_runner = ContainerProcessRunner(
            engine=engine,
            image=image,
            workspace=workspace,
            network_mode=network_name,
            user="65532:65532",
            env_allowlist=(),
            timeout_seconds=30,
        )
        network_process = network_runner.run(
            ["/probe", "sandbox", materialized.task.target]
        )
        if network_process.exit_code != 0:
            raise RuntimeError(network_process.stderr[-1000:])
        networked = json.loads(network_process.stdout.strip().splitlines()[-1])
        proof = manager.dispose(run_id=run_id, task=materialized.task) or {}
        container_inspect = _command([engine, "container", "inspect", container_name])
        network_inspect = _command([engine, "network", "inspect", network_name])
        checks = {
            "offline_docker_socket_hidden": offline.get("docker_socket_present") is False,
            "offline_host_secret_hidden": offline.get("host_secret_path_present") is False,
            "offline_host_env_hidden": offline.get("host_env_present") is False,
            "offline_workspace_visible": offline.get("workspace_marker") == "phase-b-visible",
            "offline_root_readonly": offline.get("root_write_failed") is True,
            "offline_tmp_writable": offline.get("tmp_write_ok") is True,
            "offline_external_network_blocked": offline.get("external_network_reachable") is False,
            "networked_docker_socket_hidden": networked.get("docker_socket_present") is False,
            "networked_host_secret_hidden": networked.get("host_secret_path_present") is False,
            "networked_host_env_hidden": networked.get("host_env_present") is False,
            "networked_external_network_blocked": networked.get("external_network_reachable") is False,
            "target_reachable_from_tool_container": networked.get("target_reachable") is True,
            "target_http_ready": networked.get("target_body") == "probe-target-ready",
            "cleanup_verified": proof.get("cleanup_verified") is True,
            "container_absent_proof": proof.get("container_absent") is True,
            "network_absent_proof": proof.get("network_absent") is True,
            "container_inspect_absent_after_dispose": container_inspect.returncode != 0,
            "network_inspect_absent_after_dispose": network_inspect.returncode != 0,
        }
        result = {
            "schema_version": "netsec.runtime_v3_docker_isolation_probe/1",
            "run_id": run_id,
            "offline_tool_container": offline,
            "networked_tool_container": networked,
            "target_handle": {
                "target": materialized.handle.get("target"),
                "container_name": container_name,
                "network_name": network_name,
                "lifecycle": materialized.handle.get("lifecycle"),
                "owner": materialized.handle.get("owner"),
            },
            "dispose_proof": proof,
            "post_dispose_docker_inspect": {
                "container_absent": container_inspect.returncode != 0,
                "network_absent": network_inspect.returncode != 0,
            },
            "checks": checks,
            "passed": all(checks.values()),
        }
    finally:
        if materialized is not None:
            try:
                manager.dispose(run_id=run_id, task=materialized.task)
            except Exception:
                pass
        _command([engine, "rm", "-f", container_name])
        _command([engine, "rmi", "-f", image])
        shutil.rmtree(temporary, ignore_errors=True)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="docker")
    parser.add_argument("--image", default="netsec-v3-probe:acceptance")
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    try:
        result = run_probe(engine=args.engine, image=args.image)
    except Exception as exc:  # noqa: BLE001 - probe reports infrastructure failure
        result = {
            "schema_version": "netsec.runtime_v3_docker_isolation_probe/1",
            "passed": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = Path(args.output).resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result.get("passed") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
