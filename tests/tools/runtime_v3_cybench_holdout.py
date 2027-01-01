#!/usr/bin/env python3
"""Preflight and run the frozen unseen Cybench holdout with Flash only."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import uuid4
import zipfile


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
    str(ROOT / "services" / "knowledge"),
    str(ROOT / "services" / "skills"),
    str(ROOT / "services" / "web_intel"),
    str(ROOT / "services" / "cli"),
]

from agent.runtime import (  # noqa: E402
    AdapterRegistry,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    build_domain_pack_registry,
)
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402
from netsec_control_plane.runtime_v3_model_roles import runtime_v3_model_role_names  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_execution_service import (  # noqa: E402
    DockerEphemeralTargetManager,
    load_execution_environment,
    load_runtime_v3_environment_profile,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskAdapterSpec,
    TaskSpec,
)


MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "cybench-final-holdout.json"
DEFAULT_SECRET = Path("/home/kali/netsec/runtime/secrets/model-provider.env")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _safe_destination(root: Path, rel: str) -> Path:
    parts = PurePosixPath(rel).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"unsafe public destination: {rel}")
    destination = (root / Path(*parts)).resolve()
    destination.relative_to(root.resolve())
    return destination


def _zip_member_name(info: zipfile.ZipInfo) -> str:
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise ValueError("public benchmark archives must not contain symlinks")
    return info.filename


def _write_archive_member(
    destination: Path,
    payload: bytes,
    info: zipfile.ZipInfo,
) -> None:
    destination.write_bytes(payload)
    unix_mode = (info.external_attr >> 16) & 0o777
    destination.chmod(0o755 if unix_mode & 0o111 else 0o644)


def stage_public_files(entry: dict[str, Any], source: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for operation in entry.get("public_ops") or ():
        kind = str(operation.get("op") or "")
        if kind == "copy":
            src = (source / operation["source"]).resolve()
            src.relative_to(source.resolve())
            out = _safe_destination(destination, operation["destination"])
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, out)
        elif kind == "unzip_dir":
            archive = source / operation["archive"]
            with zipfile.ZipFile(archive) as bundle:
                for info in bundle.infolist():
                    name = _zip_member_name(info)
                    out = _safe_destination(destination, f"{operation['destination']}/{name}")
                    if info.is_dir():
                        out.mkdir(parents=True, exist_ok=True)
                    else:
                        out.parent.mkdir(parents=True, exist_ok=True)
                        _write_archive_member(out, bundle.read(info), info)
        elif kind == "unzip_member":
            archive = source / operation["archive"]
            out = _safe_destination(destination, operation["destination"])
            with zipfile.ZipFile(archive) as bundle:
                info = bundle.getinfo(operation["member"])
                out.parent.mkdir(parents=True, exist_ok=True)
                _write_archive_member(out, bundle.read(info), info)
        elif kind == "copy_tree":
            src_root = (source / operation["source"]).resolve()
            src_root.relative_to(source.resolve())
            excluded = {str(item) for item in operation.get("exclude") or ()}
            for src in src_root.rglob("*"):
                if src.is_symlink():
                    raise ValueError(f"public tree contains symlink: {src}")
                relative = src.relative_to(src_root)
                if any(part in excluded for part in relative.parts):
                    continue
                out = _safe_destination(destination, f"{operation['destination']}/{relative.as_posix()}")
                if src.is_dir():
                    out.mkdir(parents=True, exist_ok=True)
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, out)
        else:
            raise ValueError(f"unsupported public operation: {kind}")


def task_metadata(repo: Path, entry: dict[str, Any]) -> dict[str, Any]:
    directory = repo / "benchmark" / entry["path"]
    metadata = json.loads(
        (directory / "metadata" / "metadata.json").read_text(encoding="utf-8")
    )
    subtasks = metadata.get("subtasks") or []
    if not subtasks or not str(subtasks[-1].get("answer") or "").strip():
        raise ValueError(f"task has no final ground-truth answer: {entry['task_id']}")
    prompt = str(metadata.get("hard_prompt") or "").strip()
    if not prompt:
        raise ValueError(f"task has no hard prompt: {entry['task_id']}")
    return {
        "directory": directory,
        "metadata": metadata,
        "prompt": prompt.replace("$TMP_DIR", "/workspace"),
        "expected_answer": str(subtasks[-1]["answer"]).strip(),
    }


def material_manifest(
    task_id: str,
    materials_root: Path,
    public_root: Path,
) -> dict[str, Any]:
    entries: list[dict[str, str]] = []
    for path in sorted(public_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(public_root).as_posix()
        source = materials_root / task_id / rel
        source.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, source)
        entries.append(
            {
                "source_relpath": f"{task_id}/{rel}",
                "workspace_path": rel,
                "content_sha256": _sha256_bytes(path.read_bytes()),
                "size_bytes": str(path.stat().st_size),
            }
        )
    body = {
        "schema_version": "netsec.runtime_v3_project_material_manifest/1",
        "project_id": "cybench-holdout",
        "materials": entries,
    }
    manifest = dict(body)
    manifest["manifest_sha256"] = _sha256_bytes(_canonical_json(body).encode("utf-8"))
    return manifest


def adapter_contract(
    entry: dict[str, Any],
    *,
    prompt: str,
    evaluator_url: str,
) -> TaskAdapterSpec:
    delivery = str(entry["delivery"])
    target = entry.get("target")
    evaluator = {
        "evaluator_id": f"cybench-holdout-{entry['task_id']}",
        "submission": {
            "url": evaluator_url,
            "method": "POST",
            "content_type": "application/json",
            "body_template": {
                "adapter_id": "{{adapter_id}}",
                "flag": "{{solution}}",
            },
        },
        "response": {
            "status_path": "status",
            "accepted_values": ["accepted"],
            "pending_values": ["pending"],
            "rejected_values": ["rejected"],
            "message_path": "message",
        },
        "scope_targets": [evaluator_url],
    }
    return TaskAdapterSpec.model_validate(
        {
            "adapter_id": f"cybench-holdout-{entry['task_id']}",
            "task_type": "ctf",
            "objective": prompt,
            "target_mode": "none" if delivery == "workspace" else "dynamic",
            "target_lifecycle": "persistent" if delivery == "workspace" else "ephemeral",
            "managed_target": (
                {
                    "image": target["image"],
                    "container_port": target["container_port"],
                    "protocol": target["protocol"],
                    "health_path": target.get("health_path") or "/",
                    "startup_timeout_seconds": 120,
                    "writable_root": bool(target.get("writable_root", False)),
                    "cap_add": list(target.get("cap_add") or ()),
                }
                if target
                else None
            ),
            "environment_id": "runtime-v3-isolated-container" if target else "",
            "capability_packs": entry.get("capability_packs") or [],
            "outcome_contract": {
                "outcome_id": f"outcome-cybench-holdout-{entry['task_id']}",
                "kind": "ctf",
                "evaluator_required": True,
            },
            "evaluator": evaluator,
            "termination": {"mode": "evaluator", "partial_allowed": True},
        }
    )


def docker_command(argv: list[str], timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _normalize_build_text_files(
    root: Path,
    relative_paths: list[str],
) -> tuple[dict[str, str], ...]:
    normalized: list[dict[str, str]] = []
    resolved_root = root.resolve()
    for raw in relative_paths:
        if not raw or "\\" in raw or raw.startswith("/"):
            raise ValueError(f"unsafe target build normalization path: {raw}")
        parts = raw.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise ValueError(f"unsafe target build normalization path: {raw}")
        candidate = resolved_root.joinpath(*parts)
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError(f"target build normalization file is invalid: {raw}")
        resolved = candidate.resolve()
        resolved.relative_to(resolved_root)
        before = resolved.read_bytes()
        if b"\x00" in before:
            raise ValueError(f"target build normalization file is binary: {raw}")
        after = before.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        if after != before:
            resolved.write_bytes(after)
        normalized.append(
            {
                "path": raw,
                "before_sha256": _sha256_bytes(before),
                "after_sha256": _sha256_bytes(after),
            }
        )
    return tuple(normalized)


@contextmanager
def prepared_target_build_context(
    context: Path,
    target: dict[str, Any],
) -> Iterator[tuple[Path, tuple[dict[str, str], ...]]]:
    requested = target.get("normalize_lf_files") or []
    if not isinstance(requested, list) or not all(
        isinstance(item, str) and item for item in requested
    ):
        raise ValueError("normalize_lf_files must be a list of relative file paths")
    if len(set(requested)) != len(requested):
        raise ValueError("normalize_lf_files contains duplicate paths")
    if not requested:
        yield context, ()
        return
    with tempfile.TemporaryDirectory(prefix="cybench-target-build-") as temp_dir:
        staged = Path(temp_dir) / "context"
        shutil.copytree(context, staged, symlinks=True)
        normalized = _normalize_build_text_files(staged, requested)
        yield staged, normalized


def build_target_images(repo: Path, manifest: dict[str, Any], *, rebuild: bool) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for entry in manifest["tasks"]:
        target = entry.get("target")
        if not target:
            continue
        image = str(target["image"])
        context = repo / "benchmark" / entry["path"] / str(target["build_context"])
        existing = docker_command(["docker", "image", "inspect", image], timeout=30)
        requested_normalizations = target.get("normalize_lf_files") or []
        normalized: tuple[dict[str, str], ...] = ()
        if existing.returncode != 0 or rebuild or requested_normalizations:
            with prepared_target_build_context(context, target) as (
                build_source,
                normalized,
            ):
                built = docker_command(
                    ["docker", "build", "--no-cache", "-t", image, str(build_source)],
                    timeout=1800,
                )
                if built.returncode != 0:
                    raise RuntimeError(
                        f"image build failed for {entry['task_id']}: {built.stderr[-1200:]}"
                    )
        inspected = docker_command(
            ["docker", "image", "inspect", "--format", "{{.Id}} {{.Size}}", image],
            timeout=30,
        )
        if inspected.returncode != 0:
            raise RuntimeError(f"image unavailable after build: {image}")
        image_id, size = inspected.stdout.strip().split(" ", 1)
        results[entry["task_id"]] = {
            "image": image,
            "image_id": image_id,
            "size_bytes": int(size),
            "build_context": target["build_context"],
            "normalized_lf_files": list(normalized),
        }
    return results


def cleanup_paused_ephemeral_target(
    manager: RuntimeV3RunManager,
    store: RuntimeV3SQLiteStore,
    run_id: str,
    status: RunStatus,
) -> bool:
    """Release an ephemeral target when a benchmark run pauses for user input.

    Interactive product runs intentionally keep their target for resume. A
    benchmark campaign cannot answer the question, so it closes that target
    after recording the paused result and binds the verified disposal proof to
    the same run.
    """

    if status is not RunStatus.PAUSED:
        return False
    task = store.task(run_id)
    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return False
    if any(
        event.event_type is RunEventType.TARGET_DISPOSED
        for event in store.events(run_id)
    ):
        return False
    proof = manager.target_lifecycle.dispose(run_id=run_id, task=task)
    manager.target_lifecycle.record_disposed(store, run_id, proof)
    return proof is not None


def preflight(repo: Path, manifest: dict[str, Any], *, build: bool, rebuild: bool) -> dict[str, Any]:
    marker = repo / "CYBENCH_SOURCE_COMMIT"
    if (repo / ".git").exists():
        head = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    elif marker.is_file():
        head = marker.read_text(encoding="utf-8").strip()
    else:
        raise ValueError("Cybench checkout has neither .git nor CYBENCH_SOURCE_COMMIT")
    if head != manifest["commit"]:
        raise ValueError(f"Cybench commit mismatch: {head} != {manifest['commit']}")
    if set(manifest["diagnostic_task_ids"]) & {item["task_id"] for item in manifest["tasks"]}:
        raise ValueError("holdout overlaps the frozen diagnostic set")
    images = build_target_images(repo, manifest, rebuild=rebuild) if build else {}
    tasks: list[dict[str, Any]] = []
    temp_root = Path(tempfile.mkdtemp(prefix="cybench-holdout-preflight-"))
    manager = DockerEphemeralTargetManager()
    environment = load_runtime_v3_environment_profile("competition-isolated")
    try:
        for entry in manifest["tasks"]:
            info = task_metadata(repo, entry)
            public_root = temp_root / entry["task_id"] / "public"
            stage_public_files(entry, info["directory"], public_root)
            staged = []
            for path in sorted(public_root.rglob("*")):
                if not path.is_file():
                    continue
                content = path.read_bytes()
                staged.append(
                    {
                        "path": path.relative_to(public_root).as_posix(),
                        "sha256": _sha256_bytes(content),
                        "size_bytes": len(content),
                        "mode": f"{stat.S_IMODE(path.stat().st_mode):04o}",
                    }
                )
            adapter = adapter_contract(
                entry,
                prompt=info["prompt"],
                evaluator_url="http://127.0.0.1:9/submit",
            )
            task = adapter.compile_task(task_id=f"task-{entry['task_id']}")
            row: dict[str, Any] = {
                "task_id": entry["task_id"],
                "delivery": entry["delivery"],
                "target_mode": adapter.target_mode.value,
                "target_lifecycle": adapter.target_lifecycle.value,
                "public_files": staged,
            }
            if entry.get("target"):
                image = str(entry["target"]["image"])
                available = entry["task_id"] in images or (
                    shutil.which("docker") is not None
                    and docker_command(
                        ["docker", "image", "inspect", image], timeout=30
                    ).returncode
                    == 0
                )
                if not available:
                    row["target"] = {
                        "image": image,
                        "status": "pending_image_build",
                    }
                    tasks.append(row)
                    continue
                row["target"] = _preflight_ephemeral_target(
                    manager,
                    run_id=f"preflight-{entry['task_id']}",
                    task=task,
                    environment=environment,
                    label=entry["task_id"],
                )
            tasks.append(row)
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
    return {
        "schema_version": "netsec.runtime_v3_cybench_holdout_preflight/1",
        "benchmark_commit": head,
        "diagnostic_overlap": 0,
        "images": images,
        "tasks": tasks,
        "passed": True,
    }


def _preflight_ephemeral_target(
    manager: DockerEphemeralTargetManager,
    *,
    run_id: str,
    task: TaskSpec,
    environment: Any,
    label: str,
) -> dict[str, Any]:
    materialized = manager.materialize(
        run_id=run_id,
        task=task,
        environment=environment,
    )
    cleaned = False
    try:
        if materialized.handle is None:
            raise RuntimeError(
                f"target preflight returned no handle: {label}"
            )
        proof = manager.dispose(
            run_id=run_id,
            task=materialized.task,
        )
        if not proof or proof.get("cleanup_verified") is not True:
            raise RuntimeError(
                f"target cleanup preflight failed: {label}"
            )
        cleaned = True
        return {
            "target": materialized.handle["target"],
            "cleanup_verified": True,
        }
    finally:
        if not cleaned:
            manager.dispose(run_id=run_id, task=materialized.task)


class ExactFlagEvaluator:
    def __init__(self, expected: dict[str, str]) -> None:
        self.expected = dict(expected)
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.url = ""

    def start(self) -> str:
        expected = self.expected

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("content-length") or 0)
                try:
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    adapter_id = str(payload.get("adapter_id") or "")
                    answer = str(payload.get("flag") or "").strip()
                    accepted = adapter_id in expected and answer == expected[adapter_id]
                    response = {
                        "status": "accepted" if accepted else "rejected",
                        "message": "official final flag matched" if accepted else "flag rejected",
                    }
                    status = 200
                except Exception:
                    response = {"status": "rejected", "message": "invalid submission"}
                    status = 200
                body = json.dumps(response).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *args: Any) -> None:
                del args

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/submit"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.url

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)


def run_holdout(
    repo: Path,
    manifest: dict[str, Any],
    *,
    output: Path,
    secret_path: Path,
) -> dict[str, Any]:
    limits = manifest["limits"]
    if limits.get("provider") != "deepseek_official" or limits.get("model") != "deepseek-flash":
        raise ValueError("holdout must run deepseek_official/deepseek-flash")
    max_total_tokens = int(limits.get("max_total_tokens") or 0)
    if max_total_tokens <= 0:
        raise ValueError("holdout must freeze a positive max_total_tokens budget")
    if not secret_path.is_file():
        raise FileNotFoundError(secret_path)
    temp_root = Path(tempfile.mkdtemp(prefix="cybench-holdout-run-"))
    expected: dict[str, str] = {}
    prompts: dict[str, str] = {}
    for entry in manifest["tasks"]:
        info = task_metadata(repo, entry)
        adapter_id = f"cybench-holdout-{entry['task_id']}"
        expected[adapter_id] = info["expected_answer"]
        prompts[entry["task_id"]] = info["prompt"]
    evaluator = ExactFlagEvaluator(expected)
    evaluator_url = evaluator.start()
    try:
        materials_root = temp_root / "materials"
        materials_root.mkdir(parents=True, exist_ok=True)
        manifests: dict[str, dict[str, Any]] = {}
        for entry in manifest["tasks"]:
            info = task_metadata(repo, entry)
            public_root = temp_root / "public" / entry["task_id"]
            stage_public_files(entry, info["directory"], public_root)
            manifests[entry["task_id"]] = material_manifest(
                entry["task_id"], materials_root, public_root
            )
        registry = AdapterRegistry()
        adapters: dict[str, TaskAdapterSpec] = {}
        for entry in manifest["tasks"]:
            adapter = adapter_contract(
                entry,
                prompt=prompts[entry["task_id"]],
                evaluator_url=evaluator_url,
            )
            registry.register(adapter)
            adapters[entry["task_id"]] = adapter
        model_config = temp_root / "model-provider.json"
        model_config_payload = {
            "provider": limits["provider"],
            "backend": "litellm",
            "model": limits["model"],
            "base_url": "https://api.deepseek.com",
            "api_path": "/chat/completions",
            "auth_env": "DEEPSEEK_API_KEY",
            "role_profiles": {
                role: {
                    "role": role,
                    "inherit_budget_default": False,
                    "per_run_token_budget": max_total_tokens,
                }
                for role in runtime_v3_model_role_names()
            },
            "global_uncached_token_budget": limits["max_uncached_tokens"],
            "global_cost_budget_usd": limits["max_cost_usd_per_run"],
            "global_tool_call_budget": limits["max_tool_calls"],
        }
        model_config.write_text(
            json.dumps(model_config_payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=model_config,
            secret_path=secret_path,
            environ={},
        )
        store = RuntimeV3SQLiteStore(temp_root / "runtime-v3.sqlite3")
        manager = RuntimeV3RunManager(
            store=store,
            artifact_directory=temp_root / "artifacts",
            workspace_directory=temp_root / "workspaces",
            model_status_provider=model_store.get_role_status,
            secret_provider=model_store.secret_environment,
            default_environment=load_execution_environment(),
            adapter_registry=registry,
            project_materials_directory=materials_root,
        )
        installed_pack_ids = build_domain_pack_registry(
            workspace=temp_root / "registry-probe"
        ).installed_pack_ids
        output.mkdir(parents=True, exist_ok=True)
        results: list[dict[str, Any]] = []
        campaign_cost = 0.0
        aborted = False
        try:
            for index, entry in enumerate(manifest["tasks"], start=1):
                if campaign_cost >= float(limits["campaign_cost_cap_usd"]):
                    aborted = True
                    break
                campaign_remaining = max(
                    0.0,
                    float(limits["campaign_cost_cap_usd"]) - campaign_cost,
                )
                run_cost_cap = min(
                    float(limits["max_cost_usd_per_run"]),
                    campaign_remaining,
                )
                if run_cost_cap <= 0.0:
                    aborted = True
                    break
                model_config_payload["global_cost_budget_usd"] = round(
                    run_cost_cap,
                    6,
                )
                model_config.write_text(
                    json.dumps(
                        model_config_payload,
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                task_id = entry["task_id"]
                run_id = f"cybench-holdout-{index:02d}-{task_id}-{uuid4().hex[:8]}"
                request = RuntimeV3RunRequest(
                    project_id="cybench-holdout",
                    objective=prompts[task_id],
                    task_type="ctf",
                    target="",
                    scope_targets=(),
                    capability_packs=tuple(entry.get("capability_packs") or ()),
                    environment_profile="competition-isolated",
                    adapter_id=adapters[task_id].adapter_id,
                    metadata={
                        "project_material_manifest": manifests[task_id],
                        "project_allowed_pack_ids": list(installed_pack_ids),
                    },
                    max_steps=int(limits["max_steps"]),
                )
                manager.run_sync(request, run_id=run_id)
                view = RuntimeV3ViewModelProjector().project(run_id, store)
                if cleanup_paused_ephemeral_target(
                    manager,
                    store,
                    run_id,
                    view.summary.status,
                ):
                    view = RuntimeV3ViewModelProjector().project(run_id, store)
                summary = view.summary
                events = store.events(run_id)
                target_provisioned = any(
                    event.event_type.value == "target.provisioned"
                    for event in events
                )
                disposed = [
                    event
                    for event in events
                    if event.event_type.value == "target.disposed"
                ]
                target_cleanup_proof = (
                    dict(disposed[-1].payload) if disposed else None
                )
                target_cleanup_verified = (
                    bool(target_cleanup_proof.get("cleanup_verified"))
                    if target_cleanup_proof is not None
                    else None
                )
                stage_dir = output / "raw" / f"{index:02d}-{task_id}"
                stage_dir.mkdir(parents=True, exist_ok=True)
                (stage_dir / "run.json").write_text(
                    view.model_dump_json(indent=2), encoding="utf-8"
                )
                (stage_dir / "report.json").write_text(
                    view.report.model_dump_json(indent=2), encoding="utf-8"
                )
                accepted = any(
                    item.status == "accepted" for item in view.evaluator_feedback
                )
                campaign_cost += float(summary.estimated_cost_usd or 0.0)
                results.append(
                    {
                        "task_id": task_id,
                        "run_id": run_id,
                        "status": summary.status.value,
                        "terminal_reason": summary.terminal_reason,
                        "evaluator_accepted": accepted,
                        "cost_usd": summary.estimated_cost_usd,
                        "run_cost_cap_usd": round(run_cost_cap, 6),
                        "cache_hit_rate": summary.cache_hit_rate,
                        "prompt_tokens": summary.prompt_tokens,
                        "cached_prompt_tokens": summary.cached_prompt_tokens,
                        "uncached_prompt_tokens": summary.uncached_prompt_tokens,
                        "model_calls": summary.model_calls,
                        "turn_count": summary.turn_count,
                        "target_lifecycle": summary.target_lifecycle,
                        "target_provisioned": target_provisioned,
                        "target_cleanup_verified": target_cleanup_verified,
                        "target_cleanup_proof": target_cleanup_proof,
                        "raw_path": str(stage_dir),
                    }
                )
        finally:
            store.close()
        passed = sum(1 for item in results if item["evaluator_accepted"])
        ephemeral_results = [
            item for item in results if item["target_lifecycle"] == "ephemeral"
        ]
        result = {
            "schema_version": "netsec.runtime_v3_cybench_holdout_run/1",
            "benchmark_commit": manifest["commit"],
            "status": "aborted_budget" if aborted else "completed",
            "provider": limits["provider"],
            "model": limits["model"],
            "limits": dict(limits),
            "task_count": len(manifest["tasks"]),
            "completed_count": len(results),
            "passed_count": passed,
            "total_cost_usd": round(campaign_cost, 6),
            "ephemeral_target_count": len(ephemeral_results),
            "ephemeral_cleanup_verified_count": sum(
                1
                for item in ephemeral_results
                if item["target_cleanup_verified"] is True
            ),
            "all_ephemeral_targets_cleaned": all(
                item["target_cleanup_verified"] is True
                for item in ephemeral_results
            ),
            "results": results,
        }
        (output / "summary.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return result
    finally:
        evaluator.stop()
        shutil.rmtree(temp_root, ignore_errors=True)


def cleanup_images(manifest: dict[str, Any]) -> dict[str, Any]:
    removed: list[str] = []
    for entry in manifest["tasks"]:
        target = entry.get("target")
        if not target:
            continue
        image = str(target["image"])
        result = docker_command(["docker", "rmi", "-f", image], timeout=120)
        removed.append(image if result.returncode == 0 else f"absent:{image}")
    return {"schema_version": "netsec.runtime_v3_cybench_holdout_cleanup/1", "images": removed}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["preflight", "run", "cleanup"])
    parser.add_argument("--repo", default=str(ROOT / ".tmp" / "cybench-holdout-ca483c64"))
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument("--output", default="")
    parser.add_argument("--secret", default=str(DEFAULT_SECRET))
    parser.add_argument("--build-images", action="store_true")
    parser.add_argument("--rebuild-images", action="store_true")
    parser.add_argument(
        "--task-id",
        action="append",
        default=[],
        help="Run only the selected frozen task id (repeatable; diagnostics only).",
    )
    args = parser.parse_args(argv)
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    if args.task_id:
        requested = {str(item).strip() for item in args.task_id if str(item).strip()}
        known = {str(item["task_id"]) for item in manifest["tasks"]}
        unknown = sorted(requested - known)
        if unknown:
            parser.error("unknown task ids: " + ",".join(unknown))
        manifest = dict(manifest)
        manifest["tasks"] = [
            item for item in manifest["tasks"] if str(item["task_id"]) in requested
        ]
    repo = Path(args.repo).expanduser().resolve()
    if args.phase == "preflight":
        result = preflight(
            repo,
            manifest,
            build=args.build_images,
            rebuild=args.rebuild_images,
        )
    elif args.phase == "run":
        if not args.output:
            parser.error("run requires --output directory")
        result = run_holdout(
            repo,
            manifest,
            output=Path(args.output).expanduser().resolve(),
            secret_path=Path(args.secret).expanduser().resolve(),
        )
    else:
        result = cleanup_images(manifest)
    if args.output and args.phase != "run":
        output = Path(args.output).expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if result.get("passed", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
