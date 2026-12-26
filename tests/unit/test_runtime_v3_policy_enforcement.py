from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from agent.runtime import AdapterRegistry  # noqa: E402
from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest  # noqa: E402
from netsec_control_plane.runtime_v3_execution import RuntimeV3RunManager  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    OutcomeContract,
    OutcomeKind,
    TaskAdapterSpec,
    TaskSpec,
)


def _manager(tmp_path: Path, **kwargs) -> RuntimeV3RunManager:
    return RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "policy.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
        **kwargs,
    )


def test_explicit_empty_project_pack_policy_does_not_inject_defaults(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    request = RuntimeV3RunRequest(
        objective="Run without domain capability packs.",
        task_type="general",
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": [],
        },
    )
    task = manager._task_for("run-empty-policy", request)
    assert task.capability_packs == ()
    manager.store.create_run("run-empty-policy", task)
    bundle = manager._production_bundle(task, request)
    assert bundle.tools.runtime.registry.allowed_pack_ids == ()
    manager.store.close()


def test_project_policy_narrows_dynamic_capability_catalog(tmp_path: Path) -> None:
    manager = _manager(
        tmp_path,
        default_environment=ExecutionEnvironmentSpec(
            environment_id="local-policy",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            supports_shell=True,
            supports_persistent_workspace=True,
            limits={
                "allowed_packs": ["web-api", "crypto"],
                "approval_policy": "auto",
            },
        ),
    )
    request = RuntimeV3RunRequest(
        objective="Keep dynamic capability discovery inside the project policy.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        capability_packs=("web-api",),
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
        },
    )
    task = manager._task_for("run-narrow-policy", request)
    assert task.capability_packs == ("web-api",)
    manager.store.create_run("run-narrow-policy", task)
    bundle = manager._production_bundle(task, request)
    registry = bundle.tools.runtime.registry
    assert registry.allowed_pack_ids == ("web-api",)
    assert registry.search("crypto") == ()
    manager.store.close()


def test_project_policy_rejects_disallowed_initial_pack(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    request = RuntimeV3RunRequest(
        objective="Reject a pack outside the project policy.",
        target="https://target.test",
        task_type="cryptography",
        scope_targets=("https://target.test",),
        capability_packs=("crypto",),
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
        },
    )
    with pytest.raises(ValueError, match="project resource policy"):
        manager._task_for("run-rejected-policy", request)
    manager.store.close()


def test_project_policy_rejects_pack_outside_selected_environment(
    tmp_path: Path,
) -> None:
    manager = _manager(
        tmp_path,
        default_environment=ExecutionEnvironmentSpec(
            environment_id="limited-policy-env",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            limits={"allowed_packs": ["web-api"], "approval_policy": "auto"},
        ),
    )
    request = RuntimeV3RunRequest(
        objective="Reject a pack excluded by the frozen environment.",
        target="https://target.test",
        task_type="cryptography",
        scope_targets=("https://target.test",),
        capability_packs=("crypto",),
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api", "crypto"],
        },
    )
    with pytest.raises(ValueError, match="execution environment"):
        manager._task_for("run-env-rejected", request)
    manager.store.close()


def test_mcp_tools_and_skill_adapter_honor_project_allowlists(
    tmp_path: Path,
) -> None:
    connector = SimpleNamespace(
        server_id="project-tool",
        enabled=True,
        approval_status="approved",
        availability="configured",
        risk_level="low",
    )
    tool = SimpleNamespace(
        server_id="project-tool",
        tool_name="inspect_artifact",
        title="Inspect artifact",
        description="Inspect an artifact through a project-enabled server.",
        input_schema={"target": {"type": "string", "required": True}},
        annotations={"readOnlyHint": True},
        availability="available_with_server",
        callable=True,
    )
    blocked_tool = SimpleNamespace(
        server_id="project-tool",
        tool_name="github_admin",
        title="GitHub admin",
        description="Requires a GitHub token.",
        input_schema={"type": "object"},
        annotations={"readOnlyHint": True},
        availability="blocked_by_credentials",
        callable=False,
        credential_mode="blocked",
        missing_credentials=("GITHUB_TOKEN",),
    )
    catalog = SimpleNamespace(
        connectors=(connector,),
        tool_schemas=(tool, blocked_tool),
    )
    manager = _manager(
        tmp_path,
        mcp_config_store=SimpleNamespace(response=lambda: catalog),
        skill_registry=object(),
    )

    assert manager._mcp_tools(allowed_server_ids=frozenset()) == ()
    allowed = manager._mcp_tools(allowed_server_ids=frozenset({"project-tool"}))
    assert len(allowed) == 1
    assert allowed[0].capability_id.startswith("mcp.project-tool.inspect_artifact")

    task = TaskSpec(
        task_id="task-policy",
        objective="Check per-run Skill policy.",
        metadata={"project_allowed_skill_ids": []},
    )
    adapter = manager._skill_adapter_for(task)
    assert adapter is not None
    assert adapter.allowed_skill_ids == frozenset()
    manager.store.close()


def test_capability_search_reports_policy_blocks_instead_of_missing_packs(
    tmp_path: Path,
) -> None:
    manager = _manager(
        tmp_path,
        default_environment=ExecutionEnvironmentSpec(
            environment_id="policy-search-env",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            limits={
                "allowed_packs": ["web-api", "crypto"],
                "approval_policy": "auto",
            },
        ),
    )
    request = RuntimeV3RunRequest(
        objective="Explain why a capability pack is unavailable.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        capability_packs=("web-api",),
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
        },
    )
    task = manager._task_for("run-policy-gap", request)
    manager.store.create_run("run-policy-gap", task)
    bundle = manager._production_bundle(task, request)
    runtime = bundle.tools.runtime
    observation = runtime.registry.execute(
        run_id="run-policy-gap",
        step=0,
        task=task,
        environment=runtime.environment,
        capability_id="capability.search",
        arguments={
            "operation": "search",
            "query": "crypto",
            "activate": False,
        },
    )
    assert observation.status == "ok"
    gap = observation.payload["gap"]
    assert gap["kind"] == "capability_policy_blocked"
    assert "crypto" in gap["blocked_pack_ids"]
    assert set(gap["blocked_pack_ids"]) <= {
        "crypto",
        "crypto-analysis",
        "crypto-rsa",
        "crypto-solvers",
    }
    assert observation.payload["activated_packs"] == []
    assert observation.payload["capability_provider"] == "internal_service"
    assert observation.payload["capability_version"] == "1"
    manager.store.close()


def test_empty_pack_policy_is_reported_as_policy_disabled(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    request = RuntimeV3RunRequest(
        objective="Run with an explicitly empty project pack policy.",
        task_type="general",
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": [],
        },
    )
    task = manager._task_for("run-empty-gap", request)
    manager.store.create_run("run-empty-gap", task)
    bundle = manager._production_bundle(task, request)
    runtime = bundle.tools.runtime
    observation = runtime.registry.execute(
        run_id="run-empty-gap",
        step=0,
        task=task,
        environment=runtime.environment,
        capability_id="capability.search",
        arguments={"operation": "search", "query": "web"},
    )
    assert observation.payload["gap"]["kind"] == "capability_policy_disabled"
    assert observation.payload["gap"]["catalog_pack_count"] == 0
    manager.store.close()


def test_adapter_metadata_cannot_widen_frozen_project_policy(
    tmp_path: Path,
) -> None:
    adapters = AdapterRegistry()
    adapters.register(
        TaskAdapterSpec(
            adapter_id="policy-fixture",
            task_type="general",
            objective="Run a policy fixture.",
            capability_packs=("web-api",),
            outcome_contract=OutcomeContract(
                outcome_id="outcome-policy-fixture",
                kind=OutcomeKind.OPEN_ENDED,
            ),
            metadata={
                "capability_packs_explicit": False,
                "project_allowed_pack_ids": ["crypto"],
            },
        )
    )
    manager = _manager(tmp_path, adapter_registry=adapters)
    request = RuntimeV3RunRequest(
        objective="Run a policy fixture.",
        task_type="general",
        adapter_id="policy-fixture",
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
        },
    )
    task = manager._task_for("run-adapter-policy", request)
    assert task.metadata["capability_packs_explicit"] is True
    assert task.metadata["project_allowed_pack_ids"] == ["web-api"]
    assert task.capability_packs == ("web-api",)
    manager.store.close()


def test_sustained_start_preflights_before_creating_operation(tmp_path: Path) -> None:
    manager = _manager(tmp_path)
    request = RuntimeV3RunRequest(
        objective="Reject an unauthorized sustained launch.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        capability_packs=("crypto",),
        continuity_mode="sustained",
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
        },
    )
    with pytest.raises(ValueError, match="project resource policy"):
        manager.start_sustained(request, operation_id="operation-rejected")
    assert manager.list_sustained_operations(include_terminal=True) == ()
    manager.store.close()


def test_stored_run_keeps_frozen_project_policy_and_rejects_widening(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    request = RuntimeV3RunRequest(
        objective="Keep the project policy frozen after persistence.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        capability_packs=("web-api",),
        metadata={
            "capability_packs_explicit": True,
            "project_allowed_pack_ids": ["web-api"],
            "project_allowed_skill_ids": [],
        },
    )
    task = manager._task_for("run-frozen-policy", request)
    manager.store.create_run("run-frozen-policy", task)
    recovered = manager._request_from_stored_task("run-frozen-policy")
    assert recovered.metadata["project_allowed_pack_ids"] == ["web-api"]
    assert recovered.metadata["project_allowed_skill_ids"] == []
    assert manager._task_for("run-frozen-policy", recovered).metadata[
        "project_allowed_pack_ids"
    ] == ["web-api"]

    widened = recovered.model_copy(
        update={
            "metadata": {
                **recovered.metadata,
                "project_allowed_pack_ids": ["web-api", "crypto"],
            }
        }
    )
    with pytest.raises(RuntimeError, match="project_allowed_pack_ids"):
        manager._task_for("run-frozen-policy", widened)
    manager.store.close()
