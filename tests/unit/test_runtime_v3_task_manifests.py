from __future__ import annotations

import json
import sys
import zipfile
from io import BytesIO
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import (  # noqa: E402
    AdapterRegistry,
    DeclarativeTaskAdapter,
    RuntimeV3SQLiteStore,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_control_plane.runtime_v3_packages import install_task_package  # noqa: E402
from netsec_control_plane.runtime_v3_task_manifests import (  # noqa: E402
    TASK_MANIFEST_FILENAME,
    TaskManifestRepository,
    task_adapter_id,
)
from netsec_control_plane.runtime_v3_task_admission import (  # noqa: E402
    attach_project_admission_resolver,
    stored_adapter_evaluator,
)
from netsec_execution_service import TargetMaterialization  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AdapterTargetMode,
    AgentAction,
    EvaluatorContract,
    EvaluatorResponseContract,
    ManagedTargetSpec,
    OutcomeContract,
    OutcomeKind,
    SubmissionContract,
    TargetLifecycleMode,
    TaskAdapterSpec,
    TaskManifestSpec,
    TerminationContract,
)


def _profile() -> TaskAdapterSpec:
    return TaskAdapterSpec(
        adapter_id="fixture-family",
        binding_mode="task_manifest",
        task_type="benchmark",
        target_mode=AdapterTargetMode.DYNAMIC,
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        environment_id="runtime-v3-isolated-container",
        capability_packs=("ctf", "exec-whitebox"),
        outcome_contract=OutcomeContract(
            outcome_id="fixture-family-outcome",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        evaluator=EvaluatorContract(
            evaluator_id="fixture-family-oracle",
            submission=SubmissionContract(
                url="https://oracle.test/submit",
                body_template={
                    "task_instance_id": "{{task_instance_id}}",
                    "flag": "{{solution}}",
                },
            ),
            response=EvaluatorResponseContract(),
            scope_targets=("https://oracle.test",),
        ),
        termination=TerminationContract(mode="evaluator"),
    )


def _manifest() -> TaskManifestSpec:
    return TaskManifestSpec(
        manifest_id="fixture-case",
        title="Fixture benchmark case",
        adapter_id="fixture-family",
        objective="Recover the fixture proof.",
        managed_target=ManagedTargetSpec(
            image="netsec/challenge:fixture",
            container_port=8080,
        ),
    )


def _archive(manifest: TaskManifestSpec) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("challenge/readme.txt", "fixture material")
        archive.writestr(
            TASK_MANIFEST_FILENAME,
            json.dumps(manifest.model_dump(mode="json")),
        )
    return buffer.getvalue()


class _LifecycleDouble:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.disposed: list[str] = []

    def materialize(self, *, run_id: str, task, environment):
        if self.fail:
            raise ValueError("fixture target image unavailable")
        target = "http://172.30.0.9:8080"
        metadata = {
            **task.metadata,
            "target_lifecycle_handle": {
                "schema_version": "netsec.runtime_v3_target_handle/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "target": target,
                "container_name": "fixture-target",
                "network_name": "fixture-network",
            },
        }
        updated = task.model_copy(
            update={"target": target, "metadata": metadata}
        )
        return TargetMaterialization(
            task=updated,
            environment=environment,
            handle=metadata["target_lifecycle_handle"],
            provisioned=True,
        )

    def dispose(self, *, run_id: str, task):
        del task
        self.disposed.append(run_id)
        return {
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
            "errors": [],
        }


def test_reusable_profile_binds_manifest_and_evaluator_uses_instance_id() -> None:
    with pytest.raises(ValueError, match="bound to a task manifest"):
        _profile().compile_task(task_id="task-unbound")
    effective = _profile().bind_task_manifest(_manifest())
    task = effective.compile_task(task_id="task-run-1")
    task = task.model_copy(
        update={
            "metadata": {**task.metadata, "task_instance_id": "fixture-case"}
        }
    )
    seen: list[bytes] = []

    def transport(_method: str, _url: str, **kwargs):
        seen.append(kwargs["body"])
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b'{"status":"accepted","message":"ok"}',
            "url": "https://oracle.test/submit",
        }

    evaluator = DeclarativeTaskAdapter(effective, transport=transport).evaluator_port()
    assert evaluator is not None
    feedback = evaluator.submit(
        task,
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{fixture}"),
        (),
    )

    assert feedback.status == "accepted"
    assert json.loads(seen[0].decode("utf-8")) == {
        "task_instance_id": "fixture-case",
        "flag": "flag{fixture}",
    }


def test_task_manifest_package_install_is_validated_and_metadata_is_separate(
    tmp_path: Path,
) -> None:
    package_root = tmp_path / "packages"
    installed = install_task_package(
        package_root,
        package_name="fixture-package",
        filename="fixture.zip",
        content=_archive(_manifest()),
        project_id="project-a",
        manifest_validator=lambda manifest: _profile().bind_task_manifest(manifest),
    )

    assert installed["adapter_id"] == task_adapter_id("fixture-package")
    assert installed["task_manifest_id"] == "fixture-case"
    record = TaskManifestRepository(package_root).get(task_adapter_id("fixture-package"))
    assert record is not None
    assert record.source_project_id == "project-a"
    assert record.manifest == _manifest()
    assert (package_root / "fixture-package" / "challenge" / "readme.txt").is_file()
    assert (package_root / "fixture-package" / TASK_MANIFEST_FILENAME).is_file()

    with pytest.raises(ValueError, match="already installed"):
        install_task_package(
            package_root,
            package_name="duplicate-package",
            filename="duplicate.zip",
            content=_archive(_manifest()),
            manifest_validator=lambda manifest: _profile().bind_task_manifest(manifest),
        )
    assert not (package_root / "duplicate-package").exists()

    with pytest.raises(ValueError, match="profile unavailable"):
        install_task_package(
            package_root,
            package_name="invalid-package",
            filename="invalid.zip",
            content=_archive(_manifest()),
            manifest_validator=lambda _manifest: (_ for _ in ()).throw(
                ValueError("profile unavailable")
            ),
        )
    assert not (package_root / "invalid-package").exists()


def test_manager_resolves_catalogues_and_preflights_installed_task_manifest(
    tmp_path: Path,
) -> None:
    registry = AdapterRegistry()
    registry.register(_profile())
    package_root = tmp_path / "packages"
    lifecycle = _LifecycleDouble()
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        package_directory=package_root,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=registry,
        ephemeral_target_manager=lifecycle,
    )
    install_task_package(
        package_root,
        package_name="fixture-package",
        filename="fixture.zip",
        content=_archive(_manifest()),
        manifest_validator=manager.validate_task_manifest,
    )

    effective_id = task_adapter_id("fixture-package")
    catalog = manager.catalog(project_id="project-a")
    row = next(item for item in catalog.adapters if item.adapter_id == effective_id)
    assert row.available is True
    assert row.source == "task_package"
    assert row.profile_id == "fixture-family"
    assert row.manifest_id == "fixture-case"
    assert row.task_package == "fixture-package"
    assert row.objective == "Recover the fixture proof."

    request = RuntimeV3RunRequest(
        objective="Recover the fixture proof with operator clarification.",
        task_type="benchmark",
        adapter_id=effective_id,
    )
    task = manager._task_for("run-manifest-fixture", request)
    assert task.adapter_id == effective_id
    assert task.objective == "Recover the fixture proof with operator clarification."
    assert task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
    assert task.metadata["task_instance_id"] == "fixture-case"
    assert task.metadata["adapter_profile_id"] == "fixture-family"
    assert task.metadata["task_package"] == "fixture-package"
    assert task.metadata["adapter_snapshot"]["binding_mode"] == "self_contained"

    registryless = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "registryless.sqlite3"),
        artifact_directory=tmp_path / "registryless-artifacts",
        workspace_directory=tmp_path / "registryless-workspaces",
        package_directory=package_root,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=AdapterRegistry(),
        ephemeral_target_manager=_LifecycleDouble(),
    )
    frozen_evaluator = stored_adapter_evaluator(registryless, task)
    assert frozen_evaluator is not None
    assert frozen_evaluator.submission.url == "https://oracle.test/submit"
    registryless.store.close()

    workspace = tmp_path / "seed-workspace"
    workspace.mkdir()
    manager._seed_task_package(workspace, task)
    assert (workspace / "challenge" / "readme.txt").is_file()
    assert not (workspace / TASK_MANIFEST_FILENAME).exists()

    preflight = manager.preflight_adapter("project-a", effective_id)
    assert preflight["passed"] is True
    assert {item["name"] for item in preflight["checks"]} >= {
        "adapter",
        "environment",
        "capability_packs",
        "evaluator",
        "managed_target",
        "cleanup",
    }
    assert len(lifecycle.disposed) == 1

    disposed_before_block = len(lifecycle.disposed)
    attach_project_admission_resolver(
        manager,
        lambda _project_id, _adapter: {
            "environment": None,
            "environment_error": "project policy disables the adapter environment",
            "capability_pack_error": "project policy disables ctf",
            "target_scope_error": "fixture target is outside project scope",
        },
    )
    blocked = manager.preflight_adapter("project-a", effective_id)
    blocked_checks = {item["name"]: item for item in blocked["checks"]}
    assert blocked["passed"] is False
    assert blocked_checks["environment"]["status"] == "failed"
    assert blocked_checks["capability_packs"]["status"] == "failed"
    assert blocked_checks["target_scope"]["status"] == "failed"
    assert blocked_checks["managed_target"]["status"] == "failed"
    assert blocked_checks["cleanup"]["status"] == "skipped"
    assert len(lifecycle.disposed) == disposed_before_block

    failed = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "failed.sqlite3"),
        artifact_directory=tmp_path / "failed-artifacts",
        workspace_directory=tmp_path / "failed-workspaces",
        package_directory=package_root,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=registry,
        ephemeral_target_manager=_LifecycleDouble(fail=True),
    )
    result = failed.preflight_adapter("project-a", effective_id)
    assert result["passed"] is False
    assert any(
        item["name"] == "managed_target" and item["status"] == "failed"
        for item in result["checks"]
    )
    failed.store.close()
    store.close()
