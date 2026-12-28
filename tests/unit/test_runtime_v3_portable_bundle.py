from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = ROOT / "deploy" / "runtime-v3" / "build_portable_bundle.py"


def _build_module():
    spec = importlib.util.spec_from_file_location(
        "netsec_portable_bundle_builder",
        BUILD_SCRIPT,
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_challenge(path: Path) -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_headless/1",
                "run_id": "portable-run",
                "task": {
                    "adapter_id": "portable-fixture",
                    "task_type": "general",
                    "objective": "Finish the portable fixture.",
                    "outcome_contract": {
                        "outcome_id": "portable-outcome",
                        "kind": "open_ended",
                    },
                    "termination": {"mode": "verifier", "partial_allowed": True},
                },
                "provider": {
                    "type": "scripted",
                    "actions": [{"kind": "finish", "finish_reason": "portable done"}],
                    "verification_status": "accepted",
                },
                "paths": {
                    "database": "state/runtime.sqlite3",
                    "artifacts": "artifacts",
                    "workspace": "workspace",
                },
                "limits": {"max_steps": 2, "wall_time_seconds": 30},
            }
        ),
        encoding="utf-8",
    )
    return path


def test_portable_bundle_is_deterministic_minimal_and_manifested(tmp_path: Path) -> None:
    builder = _build_module()
    first = tmp_path / "first.tar.gz"
    second = tmp_path / "second.tar.gz"
    first_manifest = builder.build_portable_bundle(first)
    second_manifest = builder.build_portable_bundle(second)

    assert first.read_bytes() == second.read_bytes()
    assert first_manifest["archive_sha256"] == second_manifest["archive_sha256"]
    assert first.stat().st_size <= 8 * 1024 * 1024

    with tarfile.open(first, "r:gz") as archive:
        members = {member.name: member for member in archive.getmembers()}
        prefix = "netsec-runtime-v3-portable/"
        manifest = json.loads(
            archive.extractfile(prefix + "PORTABLE_MANIFEST.json").read().decode()
        )
        assert members[prefix + "entrypoint.sh"].mode & 0o111
        assert not any("apps/web" in name for name in members)
        assert not any("/netsec_control_plane/" in name for name in members)
        assert not any("psycopg" in name for name in members)
        assert not any(name.startswith(prefix + "skills/") for name in members)
        assert prefix + "python/netsec_runtime_v3_cli/portable_model.py" in members
        assert prefix + "configs/shared/model-pricing.json" in members
        assert prefix + "LICENSE" in members
        assert prefix + "NOTICE" in members
        for component in manifest["components"][:8]:
            content = archive.extractfile(prefix + component["path"]).read()
            assert hashlib.sha256(content).hexdigest() == component["sha256"]

    assert manifest["python_requires"] == ">=3.13"
    assert manifest["bundle_version"] == (ROOT / "VERSION").read_text(
        encoding="utf-8"
    ).strip()
    assert manifest["dependencies"] == [
        {"name": "pydantic", "constraint": "==2.12.4"},
        {"name": "PyYAML", "constraint": "==6.0.3"},
    ]
    assert manifest["entrypoint"] == "./entrypoint.sh"
    assert "remote_mcp_provider" in manifest["runtime_modes"]
    assert "openai_compatible_provider" in manifest["runtime_modes"]
    assert "PostgreSQL runtime" in manifest["excluded"]


def test_extracted_bundle_runs_sqlite_artifact_only_challenge(tmp_path: Path) -> None:
    builder = _build_module()
    archive_path = tmp_path / "portable.tar.gz"
    builder.build_portable_bundle(archive_path)
    extract_root = tmp_path / "extract"
    extract_root.mkdir()
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(extract_root, filter="data")
    bundle_root = extract_root / "netsec-runtime-v3-portable"
    challenge = _write_challenge(tmp_path / "challenge.yaml")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(bundle_root / "python")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "netsec_runtime_v3_cli.cli",
            "run",
            "--task",
            str(challenge),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["status"] == "succeeded"
    assert Path(payload["database_path"]).is_file()
    assert Path(payload["report_path"]).is_file()
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import netsec_runtime_v3_cli, agent.runtime;"
                "print(netsec_runtime_v3_cli.__file__);"
                "print(agent.runtime.__file__)"
            ),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert str(bundle_root / "python") in probe.stdout


def test_portable_runtime_executes_platform_and_mcp_provider_mode(tmp_path: Path) -> None:
    builder = _build_module()
    archive_path = tmp_path / "portable.tar.gz"
    builder.build_portable_bundle(archive_path)
    extract_root = tmp_path / "extract"
    extract_root.mkdir()
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(extract_root, filter="data")
    bundle_root = extract_root / "netsec-runtime-v3-portable"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(bundle_root / "python")
    script = r'''
from agent.runtime import CapabilityRegistry
from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)

capability = CapabilityDescriptor(
    capability_id="remote.fixture",
    domains=("remote",),
    description="Remote fixture",
    provider_chain=(CapabilityProviderKind.REMOTE_MCP,),
)
registry = CapabilityRegistry(
    (capability,),
    {
        CapabilityProviderKind.REMOTE_MCP: lambda arguments, task, provider: {
            "kind": "remote_result",
            "status": "ok",
            "summary": provider.value,
        }
    },
)
task = TaskSpec(
    task_id="portable-mcp",
    objective="Run through remote MCP.",
    capability_ids=("remote.fixture",),
)
environment = ExecutionEnvironmentSpec(
    environment_id="portable-platform",
    kind=ExecutionEnvironmentKind.PLATFORM_SANDBOX,
    limits={"available_providers": ["remote_mcp"]},
)
observation = registry.execute(
    run_id="portable-mcp-run",
    step=0,
    task=task,
    environment=environment,
    capability_id="remote.fixture",
    arguments={},
)
assert observation.status == "ok"
assert observation.summary == "remote_mcp"
print("portable-mcp-ok")
'''
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert "portable-mcp-ok" in completed.stdout


def test_portable_cli_initializes_doctor_and_local_environment(tmp_path: Path) -> None:
    builder = _build_module()
    archive_path = tmp_path / "portable.tar.gz"
    builder.build_portable_bundle(archive_path)
    extract_root = tmp_path / "extract"
    extract_root.mkdir()
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(extract_root, filter="data")
    bundle_root = extract_root / "netsec-runtime-v3-portable"
    home = tmp_path / "operator-home"
    blocker = tmp_path / "portable-site"
    blocker.mkdir()
    (blocker / "sitecustomize.py").write_text(
        "import sys\n"
        "class _BlockControlPlane:\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        if fullname == 'netsec_control_plane' or fullname.startswith('netsec_control_plane.'):\n"
        "            raise ModuleNotFoundError(fullname)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockControlPlane())\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        (str(blocker), str(bundle_root / "python"))
    )
    env.pop("NETSEC_HOME", None)

    def run_cli(*arguments: str) -> dict:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "netsec_runtime_v3_cli.cli",
                *arguments,
                "--home",
                str(home),
                "--json",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        return json.loads(completed.stdout)

    initialized = run_cli("init")
    doctor = run_cli("doctor")
    saved = run_cli(
        "env",
        "add",
        "local",
        "portable-local",
        "--pack",
        "exec-whitebox",
    )
    checked = run_cli("env", "check", "portable-local")

    assert initialized["path_profile"] == "portable"
    assert Path(initialized["manifest_path"]).is_relative_to(home)
    assert doctor["status"] in {"ready", "degraded"}
    assert saved["profile"]["kind"] == "local_vm"
    assert checked["schema_version"] == "netsec.operator_environment_readiness/1"
    assert checked["profile_id"] == "portable-local"

    discovery = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from pathlib import Path;"
                "from netsec_execution_service import load_runtime_v3_environment_profile;"
                "from netsec_runtime_v3_cli.runtime_home import PROJECT_ROOT;"
                "environment=load_runtime_v3_environment_profile('kali-full');"
                "assert environment.supports_browser;"
                f"assert PROJECT_ROOT.resolve() == Path({str(bundle_root)!r}).resolve()"
            ),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert discovery.returncode == 0, discovery.stderr or discovery.stdout

    serve_check = subprocess.run(
        [
            sys.executable,
            "-m",
            "netsec_runtime_v3_cli.cli",
            "serve",
            "--check",
            "--home",
            str(home),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert serve_check.returncode == 2
    assert "control-plane package" in serve_check.stderr
    assert "pip install -e '.[control-plane]'" in serve_check.stderr
