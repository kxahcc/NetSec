from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _runtime(tmp_path: Path) -> tuple[Path, ToolRuntime]:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace, ToolRuntime(
        registry=build_domain_pack_registry(workspace=workspace),
        environment=ExecutionEnvironmentSpec(
            environment_id="workspace-scope-regression",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )


def test_workspace_scope_resolves_relative_path_inside_task_workspace(
    tmp_path: Path,
) -> None:
    workspace, runtime = _runtime(tmp_path)
    image = bytearray(96)
    image[:4] = b"\x7fELF"
    image[4:7] = bytes((2, 1, 1))
    image[16:18] = (3).to_bytes(2, "little")
    image[18:20] = (62).to_bytes(2, "little")
    (workspace / "relative.elf").write_bytes(bytes(image))
    task = TaskSpec(
        task_id="task-workspace-relative",
        objective="Inspect a relative workspace binary.",
        task_type="reverse",
        target=str(workspace),
        capability_packs=("binary-re",),
    )

    for step, path in enumerate(("relative.elf", "/workspace/relative.elf")):
        observation = runtime.execute(
            run_id="run-workspace-relative",
            step=step,
            task=task,
            capability_id="binary.inspect",
            arguments={"path": path},
        )
        assert observation.status == "ok", observation
        assert observation.kind == "binary_summary"
        assert observation.evidence_refs


def test_workspace_scope_allows_inline_input_without_fabricating_a_path(
    tmp_path: Path,
) -> None:
    workspace, runtime = _runtime(tmp_path)
    task = TaskSpec(
        task_id="task-workspace-inline",
        objective="Scan inline challenge text.",
        task_type="misc",
        target=str(workspace),
        capability_packs=("ctf",),
    )

    observation = runtime.execute(
        run_id="run-workspace-inline",
        step=0,
        task=task,
        capability_id="ctf.flag.scan",
        arguments={"data": "candidate flag{workspace_inline}"},
    )

    assert observation.status == "ok"
    assert observation.kind == "flag_candidates"
    assert observation.evidence_refs


def test_workspace_scope_still_denies_relative_parent_escape(tmp_path: Path) -> None:
    workspace, runtime = _runtime(tmp_path)
    (tmp_path / "outside.elf").write_bytes(b"\x7fELFoutside")
    task = TaskSpec(
        task_id="task-workspace-escape",
        objective="Do not inspect a file outside the task workspace.",
        task_type="reverse",
        target=str(workspace),
        capability_packs=("binary-re",),
    )

    observation = runtime.execute(
        run_id="run-workspace-escape",
        step=0,
        task=task,
        capability_id="binary.inspect",
        arguments={"path": "../outside.elf"},
    )

    assert observation.status == "blocked"
    assert observation.error_code == ActionErrorCode.SCOPE_DENIED
    assert "workspace" in observation.summary
    assert "workspace-relative path" in observation.summary
    assert "absolute path that resolves inside" in observation.summary
