from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from agent.core.models import ToolOutput, ToolSpec  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_agent_framework.runtime_v3 import build_domain_pack_registry  # noqa: E402
from netsec_agent_framework.runtime_v3.capabilities import (  # noqa: E402
    resolve_effect_class,
)
from netsec_control_plane.runtime_v3_tool_bridge import ReviewedToolBridge  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


class FakeExecutor:
    def execute(self, tool: ToolSpec, decision):
        return ToolOutput(
            tool_id=tool.id,
            command=("fixture", str(decision.tool_call.arguments.get("url", ""))),
            status="ok",
            returncode=0,
            stdout="reviewed-tool-ok",
            stderr="",
            started_at="start",
            ended_at="end",
            summary="reviewed tool completed",
            request_arguments=dict(decision.tool_call.arguments),
        )


def test_reviewed_tool_bridge_exposes_v3_capability_without_model_dsl(
    tmp_path: Path,
) -> None:
    tool = ToolSpec(
        id="fixture_web_probe",
        binary="internal",
        category="web_validation",
        phases=("web_validation",),
        risk_level="low",
        timeout_seconds=10,
        input_schema={"url": "url"},
        output_parser="fixture_parser",
        notes="Fixture reviewed web validation tool.",
    )
    bridge = ReviewedToolBridge(
        registry=ToolRegistry([tool]),
        workspace=tmp_path / "workspace",
        executor_factory=lambda _tool, _task: FakeExecutor(),
    )
    registry = build_domain_pack_registry(
        workspace=tmp_path / "workspace",
        extra_packs=bridge.packs(),
    )
    task = TaskSpec(
        task_id="task-reviewed",
        objective="Use a reviewed web adapter.",
        task_type="web",
        target="https://target.test",
        capability_packs=("reviewed-web",),
    )
    capabilities = registry.capabilities_for_task(task)
    capability = next(
        item for item in capabilities if item.capability_id == "native.fixture_web_probe"
    )

    assert capability.metadata["reviewed_tool_id"] == "fixture_web_probe"
    assert capability.input_schema["url"]["required"] is True
    observation = registry.execute(
        run_id="run-reviewed",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id=capability.capability_id,
        arguments={"url": "https://target.test"},
    )

    assert observation.status == "ok"
    assert observation.payload["tool_id"] == "fixture_web_probe"
    assert observation.payload["stdout"] == "reviewed-tool-ok"
    assert "claim_repair" not in observation.payload


def test_default_reviewed_tool_registry_builds_domain_packs(tmp_path: Path) -> None:
    bridge = ReviewedToolBridge.from_file(
        ROOT / "configs" / "tool-registry.yaml",
        workspace=tmp_path / "workspace",
    )
    packs = bridge.packs()
    capability_ids = {
        capability.capability_id
        for pack in packs
        for capability in pack.definition.capabilities
    }

    assert len(packs) >= 7
    assert "native.nmap_scan" in capability_ids
    assert "native.ffuf_content_discovery" in capability_ids
    assert "native.metasploit_module_run" in capability_ids
    assert "native.netexec_protocol_enum" in capability_ids


def test_reviewed_http_and_command_effects_are_action_scoped(tmp_path: Path) -> None:
    tool = ToolSpec(
        id="fixture_http_probe",
        binary="internal",
        category="web_validation",
        phases=("web_validation",),
        risk_level="low",
        timeout_seconds=10,
        input_schema={"url": "url", "method": "enum_get_head_options_post_put_patch_delete"},
        notes="Fixture reviewed HTTP probe.",
    )
    bridge = ReviewedToolBridge(
        registry=ToolRegistry([tool]),
        workspace=tmp_path / "workspace",
        executor_factory=lambda _tool, _task: FakeExecutor(),
    )
    http_capability = bridge.packs()[0].definition.capabilities[0]

    assert resolve_effect_class(http_capability, {"method": "GET"}) == EffectClass.READ_ONLY
    assert (
        resolve_effect_class(http_capability, {"method": "POST"})
        == EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert http_capability.supports_cleanup is True
    assert "cleanup_for" not in http_capability.input_schema

    default_bridge = ReviewedToolBridge.from_file(
        ROOT / "configs" / "tool-registry.yaml",
        workspace=tmp_path / "workspace-default",
    )
    capabilities = {
        capability.capability_id: capability
        for pack in default_bridge.packs()
        for capability in pack.definition.capabilities
    }
    shell = capabilities["native.local_shell_command"]
    assert shell.effect_class == EffectClass.EXTERNAL_SIDE_EFFECT
    assert shell.supports_cleanup is True

