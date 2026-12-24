from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from agent.kernel.arguments import (  # noqa: E402
    CapabilityArgumentError,
    resolve_declared_target_argument,
    validate_capability_arguments,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _capability(input_schema: dict) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id="fixture.read",
        description="Read a fixture input.",
        input_schema=input_schema,
        requires_scope=False,
        scope_type="none",
    )


def test_legacy_schema_rejects_missing_wrong_type_and_unknown_arguments() -> None:
    capability = _capability(
        {
            "url": {"type": "string", "required": True},
            "timeout": {"type": "integer", "required": False},
        }
    )

    validate_capability_arguments(capability, {"url": "https://target.test"})
    with pytest.raises(CapabilityArgumentError, match="missing required"):
        validate_capability_arguments(capability, {})
    with pytest.raises(CapabilityArgumentError, match="must be integer"):
        validate_capability_arguments(
            capability,
            {"url": "https://target.test", "timeout": "not-an-integer"},
        )
    with pytest.raises(CapabilityArgumentError, match="undeclared argument"):
        validate_capability_arguments(
            capability,
            {"url": "https://target.test", "target": "https://allowed.test"},
        )


def test_open_json_schema_still_rejects_competing_target_aliases() -> None:
    capability = _capability(
        {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
            "additionalProperties": True,
        }
    )
    validate_capability_arguments(
        capability,
        {"url": "https://target.test", "extra": "allowed"},
    )
    assert resolve_declared_target_argument(
        capability,
        {"url": "https://target.test", "extra": "allowed"},
    ) == "https://target.test"
    with pytest.raises(CapabilityArgumentError, match="undeclared target"):
        resolve_declared_target_argument(
            capability,
            {"url": "https://target.test", "target": "https://allowed.test"},
        )


def test_object_arguments_follow_json_schema_additional_properties_default() -> None:
    capability = _capability(
        {
            "headers": {"type": "object", "required": False},
            "closed": {
                "type": "object",
                "additionalProperties": False,
                "required": False,
            },
        }
    )

    validate_capability_arguments(
        capability,
        {"headers": {"Host": "target.test", "X-Test": "1"}},
    )
    with pytest.raises(CapabilityArgumentError, match="undeclared property"):
        validate_capability_arguments(
            capability,
            {"closed": {"unexpected": "value"}},
        )


def test_numeric_schema_errors_report_the_declared_bounds() -> None:
    capability = _capability(
        {
            "limit": {
                "type": "integer",
                "required": False,
                "minimum": 1,
                "maximum": 100,
            }
        }
    )
    with pytest.raises(CapabilityArgumentError, match=r"maximum \(100\)"):
        validate_capability_arguments(capability, {"limit": 101})
    with pytest.raises(CapabilityArgumentError, match=r"minimum \(1\)"):
        validate_capability_arguments(capability, {"limit": 0})


def test_http_target_alias_cannot_bypass_scope_or_reach_transport(tmp_path: Path) -> None:
    requests: list[str] = []

    def transport(method, url, **kwargs):
        del method, kwargs
        requests.append(url)
        return {"status": 200, "headers": {}, "body": b"ok", "url": url}

    registry = build_domain_pack_registry(
        workspace=tmp_path,
        http_transport=transport,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://allowed.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="scope-alias-audit",
        objective="Read only the allowed target.",
        task_type="web",
        target="https://allowed.test",
        capability_packs=("web-api",),
    )

    observation = runtime.execute(
        run_id="run-scope-alias",
        step=0,
        task=task,
        capability_id="web.http.request",
        arguments={
            "target": "https://allowed.test/authorized",
            "url": "https://evil.test/escape",
            "method": "GET",
        },
    )

    assert observation.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert requests == []


def test_workspace_target_alias_cannot_read_outside_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    inside = workspace / "inside.txt"
    outside = tmp_path / "outside.txt"
    inside.write_text("allowed", encoding="utf-8")
    outside.write_text("OUTSIDE-SECRET", encoding="utf-8")

    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="workspace-alias-audit",
        objective="Read only workspace files.",
        task_type="whitebox",
        target=str(inside),
        capability_packs=("exec-whitebox",),
    )

    observation = runtime.execute(
        run_id="run-workspace-alias",
        step=0,
        task=task,
        capability_id="whitebox.file.read",
        arguments={"target": str(inside), "path": str(outside)},
    )

    assert observation.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert "OUTSIDE-SECRET" not in str(observation.model_dump(mode="json"))
