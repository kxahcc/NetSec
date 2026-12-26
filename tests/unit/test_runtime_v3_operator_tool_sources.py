from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/knowledge",
    "services/skills",
    "services/web_intel",
):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from agent.runtime import build_domain_pack_registry  # noqa: E402
from agent.kernel.errors import ToolTimeoutError  # noqa: E402
from agent.providers.providers import LocalProcessRunner  # noqa: E402
from agent.tools.external_cli_pack import build_external_cli_argv  # noqa: E402
from netsec_control_plane.runtime_v3_environment_profile_store import (  # noqa: E402
    EnvironmentProfileStore,
    OperatorEnvironmentProfilePayload,
    OperatorEnvironmentProfileUpdate,
)
from netsec_control_plane.runtime_v3_external_tools import (  # noqa: E402
    ExternalCliToolStore,
    OperatorExternalCliToolUpdate,
    attach_external_tool_provider,
    discover_environment_executables,
    load_external_cli_tools,
)
from netsec_execution_service import (  # noqa: E402
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_profiles,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ExternalCliArgumentSpec,
    ExternalCliResultProjection,
    ExternalCliToolDocument,
    ExternalCliToolSpec,
    TaskSpec,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_client  # noqa: E402


def _tool(*, command: tuple[str, ...] = (sys.executable, "-c", "print(123)")) -> ExternalCliToolSpec:
    return ExternalCliToolSpec(
        capability_id="external.fixture.inspect",
        pack_id="external-fixture",
        title="Fixture external inspector",
        description="Inspect one authorized target with an organizer-provided executable.",
        command=command,
        arguments=(
            ExternalCliArgumentSpec(
                name="target",
                flag="--target",
                type="string",
                required=True,
                description="Authorized target value.",
            ),
            ExternalCliArgumentSpec(
                name="headers",
                flag="--header",
                type="array",
                mode="repeat",
                items_type="string",
            ),
            ExternalCliArgumentSpec(
                name="verbose",
                flag="--verbose",
                type="boolean",
                mode="switch",
            ),
            ExternalCliArgumentSpec(
                name="options",
                flag="--options",
                type="object",
                mode="json",
            ),
        ),
        domains=("recon", "external"),
        effect_class=EffectClass.READ_ONLY,
        scope_type="network",
        requires_scope=True,
        target_argument="target",
        risk="low",
        output_mode="json",
    )


def _remote_environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="operator-remote-vm",
        title="Organizer VM",
        kind=ExecutionEnvironmentKind.HYBRID,
        network_policy="operator_trusted",
        filesystem_policy="run_workspace",
        supports_shell=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        limits={
            "available_providers": ["internal_service", "native_process"],
            "remote_shell": {
                "host": "organizer.example",
                "user": "competitor",
                "known_hosts_file": "/opt/netsec/known_hosts",
                "identity_file": "/opt/netsec/id_ed25519",
                "remote_workspace": "/home/competitor/netsec",
            },
        },
    )


def test_external_cli_contract_is_declarative_and_rejects_workflow_controls() -> None:
    tool = _tool()
    assert tool.input_schema()["target"]["required"] is True
    assert tool.input_schema()["headers"]["items"] == {"type": "string"}
    with pytest.raises(ValueError, match="external capability_id"):
        ExternalCliToolSpec(
            capability_id="benchmark.special",
            description="Not an external capability.",
            command=("tool",),
        )
    with pytest.raises(ValueError, match="requires_scope"):
        ExternalCliToolSpec(
            capability_id="external.invalid.scope",
            description="Scope must be explicit.",
            command=("tool",),
            scope_type="none",
            requires_scope=True,
        )
    with pytest.raises(ValueError, match="target_argument"):
        ExternalCliToolSpec(
            capability_id="external.invalid.target",
            description="Target argument must name a declared required field.",
            command=("tool",),
            arguments=(
                ExternalCliArgumentSpec(name="target", flag="--target", required=False),
                ExternalCliArgumentSpec(name="other", flag="--other"),
            ),
            target_argument="other",
        )
    with pytest.raises(ValueError, match="mode"):
        ExternalCliArgumentSpec(
            name="odd",
            flag="--odd",
            type="string",
            mode="repeat",
        )
    with pytest.raises(ValueError, match="argument flag"):
        ExternalCliArgumentSpec(name="target", flag="--bad flag")
    with pytest.raises(ValueError, match="flags must be unique"):
        ExternalCliToolSpec(
            capability_id="external.invalid.flags",
            description="Duplicate flags would make the mapping ambiguous.",
            command=("tool",),
            arguments=(
                ExternalCliArgumentSpec(name="first", flag="--same"),
                ExternalCliArgumentSpec(name="second", flag="--same"),
            ),
            scope_type="none",
            requires_scope=False,
        )
    with pytest.raises(ValueError):
        ExternalCliToolSpec(
            **_tool().model_dump(mode="python"),
            workflow="fixed-steps",
        )


def test_external_cli_argv_mapping_uses_fixed_flags_and_json_without_shell() -> None:
    tool = _tool()
    argv = build_external_cli_argv(
        tool,
        {
            "target": "https://target.example",
            "headers": ["X-Test: one", "X-Test: two"],
            "verbose": True,
            "options": {"mode": "safe", "count": 2},
        },
    )
    assert argv[:3] == [sys.executable, "-c", "print(123)"]
    assert argv[3:] == [
        "--target",
        "https://target.example",
        "--header",
        "X-Test: one",
        "--header",
        "X-Test: two",
        "--verbose",
        "--options",
        '{"count":2,"mode":"safe"}',
    ]
    injected = build_external_cli_argv(
        tool,
        {"target": "; rm -rf / #"},
    )
    assert injected[-1] == "; rm -rf / #"
    assert injected.count("; rm -rf / #") == 1
    with pytest.raises(ValueError, match="required"):
        build_external_cli_argv(tool, {})
    with pytest.raises(ValueError, match="undeclared"):
        build_external_cli_argv(tool, {"target": "x", "workflow": "bad"})


def test_external_cli_supports_positional_arguments_in_order() -> None:
    tool = ExternalCliToolSpec(
        capability_id="external.fixture.positional",
        description="Run a competition CLI whose target and format are positional.",
        command=("organizer-scan", "scan"),
        arguments=(
            ExternalCliArgumentSpec(
                name="target",
                flag="",
                type="string",
                mode="positional",
                required=True,
            ),
            ExternalCliArgumentSpec(
                name="format",
                flag="",
                type="string",
                mode="positional",
            ),
        ),
        scope_type="network",
        requires_scope=True,
        target_argument="target",
        effect_class=EffectClass.READ_ONLY,
    )
    assert build_external_cli_argv(
        tool,
        {"target": "https://target.example", "format": "json"},
    ) == ["organizer-scan", "scan", "https://target.example", "json"]
    with pytest.raises(ValueError, match="must not declare a flag"):
        ExternalCliArgumentSpec(
            name="target",
            flag="--target",
            type="string",
            mode="positional",
        )
    with pytest.raises(ValueError, match="scalar"):
        ExternalCliArgumentSpec(
            name="target",
            flag="",
            type="array",
            mode="positional",
        )


def test_external_cli_managed_argv_mode_is_read_only_and_never_uses_a_shell() -> None:
    tool = ExternalCliToolSpec(
        capability_id="external.fixture.raw-readonly",
        description="Run a competition-provided read-only analysis executable.",
        invocation_mode="argv",
        command=(sys.executable, "-c", "import json,sys; print(json.dumps(sys.argv[1:]))"),
        arguments=(),
        domains=("external",),
        effect_class=EffectClass.READ_ONLY,
        read_only_reviewed=True,
        scope_type="none",
        requires_scope=False,
        output_mode="json",
    )
    assert tool.input_schema()["argv"]["type"] == "array"
    assert tool.input_schema()["argv"]["items"] == {"type": "string"}
    assert build_external_cli_argv(tool, {"argv": ["--json", "x; rm -rf /"]})[-2:] == [
        "--json",
        "x; rm -rf /",
    ]
    with pytest.raises(ValueError, match="array of strings"):
        build_external_cli_argv(tool, {"argv": "--json"})
    with pytest.raises(ValueError, match="item 0 must be a string"):
        build_external_cli_argv(tool, {"argv": [12]})
    with pytest.raises(ValueError, match="undeclared"):
        build_external_cli_argv(tool, {"target": "https://target.example"})
    with pytest.raises(ValueError, match="read_only"):
        ExternalCliToolSpec(
            capability_id="external.fixture.raw-side-effect",
            description="Read-only argv mode must not claim side effects.",
            invocation_mode="argv",
            command=("tool",),
            scope_type="none",
            requires_scope=False,
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            read_only_reviewed=True,
        )
    with pytest.raises(ValueError, match="target scope"):
        ExternalCliToolSpec(
            capability_id="external.fixture.raw-scoped",
            description="Raw argv mode cannot claim a target argument.",
            invocation_mode="argv",
            command=("tool",),
            scope_type="network",
            requires_scope=True,
            read_only_reviewed=True,
        )
    with pytest.raises(ValueError, match="read-only review"):
        ExternalCliToolSpec(
            capability_id="external.fixture.raw-unreviewed",
            description="Raw argv mode requires an explicit operator review.",
            invocation_mode="argv",
            command=("tool",),
            scope_type="none",
            requires_scope=False,
        )


def test_environment_executable_discovery_filters_bounds_and_marks_registered() -> None:
    calls: list[list[str]] = []

    class RecordingRunner:
        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            calls.append(list(argv))
            return SimpleNamespace(
                exit_code=0,
                stdout="python3\ntool-one\nbad name\n../escape\npython3\ntool-two\n",
                stderr="",
                timed_out=False,
            )

    tool = _tool(command=("python3", "-c", "print(123)"))
    response = discover_environment_executables(
        "kali-full",
        registered_tools=(tool,),
        runner=RecordingRunner(),
        limit=1,
    )
    assert response.executable_count == 3
    assert [item.executable for item in response.candidates] == ["python3"]
    assert response.candidates[0].registered_capability_ids == (tool.capability_id,)
    assert response.truncated is True
    assert len(calls) == 1
    assert calls[0][:2] == ["sh", "-c"]
    assert "find" in calls[0][2]

    filtered = discover_environment_executables(
        "kali-full",
        query="tool",
        registered_tools=(tool,),
        runner=RecordingRunner(),
        limit=10,
    )
    assert [item.executable for item in filtered.candidates] == ["tool-one", "tool-two"]
    assert filtered.truncated is False


def test_environment_executable_discovery_route_is_available(tmp_path: Path) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        response = client.get(
            "/runtime-v3/operator/environment-profiles/kali-full/executables",
            params={"query": "python", "limit": 5},
        )
    finally:
        client.close()
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["schema_version"] == "netsec.operator_environment_executables/1"
    assert payload["environment_profile"] == "kali-full"
    assert isinstance(payload["candidates"], list)
    assert len(payload["candidates"]) <= 5


def test_external_cli_managed_argv_runs_through_real_runner(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tool = ExternalCliToolSpec(
        capability_id="external.fixture.argv-run",
        description="Run a managed read-only argv command through a real process runner.",
        invocation_mode="argv",
        command=(
            sys.executable,
            "-c",
            "import json,sys; print(json.dumps(sys.argv[1:]))",
        ),
        effect_class=EffectClass.READ_ONLY,
        read_only_reviewed=True,
        scope_type="none",
        requires_scope=False,
        output_mode="json",
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=LocalProcessRunner(timeout_seconds=10),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        limits={"available_providers": ["internal_service", "native_process"]},
    )
    observation = registry.execute(
        run_id="run-external-argv",
        step=1,
        task=TaskSpec(
            task_id="external-argv-task",
            objective="Run argv without a shell boundary.",
            task_type="general",
            capability_packs=(tool.pack_id,),
        ),
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"argv": ["a;b", "c d", "--flag"]},
    )
    assert observation.status == "ok"
    assert observation.payload["invocation_mode"] == "argv"
    assert observation.payload["parsed_json"] == ["a;b", "c d", "--flag"]


def test_external_cli_side_effect_capability_can_participate_in_cleanup() -> None:
    tool = _tool().model_copy(
        update={
            "effect_class": EffectClass.EXTERNAL_SIDE_EFFECT,
            "scope_type": "none",
            "requires_scope": False,
            "target_argument": "",
        }
    )
    registry = build_domain_pack_registry(
        workspace=ROOT / "runtime" / "tmp-external-cleanup",
        process_runner=LocalProcessRunner(timeout_seconds=10),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    capability = next(
        item
        for item in registry.capabilities_for_task(
            TaskSpec(
                task_id="external-cleanup",
                objective="Review cleanup classification.",
                capability_packs=(tool.pack_id,),
            )
        )
        if item.capability_id == tool.capability_id
    )

    assert capability.supports_cleanup is True


def test_external_cli_result_exposes_bounded_output_and_timeout_partial_output() -> None:
    tool = _tool()
    workspace = ROOT / "runtime" / "tmp-external-output"

    class TruncatedRunner:
        timeout_seconds = 30
        output_limit = 1000

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del argv, cwd, env, input_text
            return SimpleNamespace(
                exit_code=0,
                stdout='{"ok": true}\n',
                stderr="warning",
                timed_out=False,
                stdout_truncated=True,
                stderr_truncated=False,
            )

    class TimedOutRunner:
        timeout_seconds = 30
        output_limit = 1000

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del argv, cwd, env, input_text
            raise ToolTimeoutError(
                "external process timed out",
                stdout="partial findings",
                stderr="partial warning",
                stdout_truncated=False,
                stderr_truncated=True,
            )

    task = TaskSpec(
        task_id="external-output",
        objective="Inspect bounded external output.",
        task_type="recon",
        capability_packs=(tool.pack_id,),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        limits={"available_providers": ["internal_service", "native_process"]},
    )

    truncated_registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=TruncatedRunner(),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    truncated = truncated_registry.execute(
        run_id="run-external-truncated",
        step=1,
        task=task,
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"target": "https://target.example"},
    )
    assert truncated.status == "ok"
    assert truncated.payload["stdout_truncated"] is True
    assert truncated.payload["stderr_truncated"] is False

    timeout_registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=TimedOutRunner(),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    timed_out = timeout_registry.execute(
        run_id="run-external-timeout",
        step=2,
        task=task,
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"target": "https://target.example"},
    )
    assert timed_out.status == "error"
    assert timed_out.error_code is not None
    assert timed_out.payload["timed_out"] is True
    assert timed_out.payload["partial_output"] is True
    assert timed_out.payload["stdout"] == "partial findings"
    assert timed_out.payload["stderr"] == "partial warning"
    assert timed_out.payload["stdout_truncated"] is False
    assert timed_out.payload["stderr_truncated"] is True


def test_external_cli_pack_executes_through_selected_runner_and_normalizes_json() -> None:
    tool = _tool()
    calls: list[list[str]] = []

    class RecordingRunner:
        timeout_seconds = 30
        output_limit = 1000

        def run(self, argv, *, cwd=None, env=None, input_text=None):
            del cwd, env, input_text
            calls.append(list(argv))
            return SimpleNamespace(exit_code=0, stdout='{"ok": true}\n', stderr="", timed_out=False)

    runner = RecordingRunner()
    workspace = ROOT / "runtime" / "tmp-operator-test"
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        limits={"available_providers": ["internal_service", "native_process"]},
    )
    task = TaskSpec(
        task_id="external-task",
        objective="Run the configured external tool.",
        task_type="recon",
        capability_packs=(tool.pack_id,),
    )
    observation = registry.execute(
        run_id="run-external",
        step=1,
        task=task,
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"target": "https://target.example", "verbose": True},
    )
    assert observation.status == "ok"
    assert observation.kind == "external_cli_result"
    assert observation.payload["parsed_json"] == {"ok": True}
    assert observation.payload["exit_code"] == 0
    assert calls == [[sys.executable, "-c", "print(123)", "--target", "https://target.example", "--verbose"]]


def test_external_cli_pack_runs_through_real_local_process_runner(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tool = _tool(
        command=(
            sys.executable,
            "-c",
            'import json,sys; print(json.dumps({"target": sys.argv[2]}))',
        )
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=LocalProcessRunner(timeout_seconds=10),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        limits={"available_providers": ["internal_service", "native_process"]},
    )
    task = TaskSpec(
        task_id="external-real-task",
        objective="Run the configured external tool through a real bounded process.",
        task_type="recon",
        capability_packs=(tool.pack_id,),
    )
    observation = registry.execute(
        run_id="run-external-real",
        step=1,
        task=task,
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"target": "https://target.example"},
    )
    assert observation.status == "ok"
    assert observation.payload["parsed_json"] == {"target": "https://target.example"}


def test_external_cli_json_projection_flows_into_normalized_capability_result(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    payload = {
        "assets": [
            {
                "asset_type": "host",
                "value": "target.example",
                "attributes": {"role": "web"},
                "confidence": 0.9,
            }
        ],
        "coverage": [
            {
                "surface": "web",
                "subject": "target.example",
                "state": "observed",
                "summary": "HTTP surface observed",
                "details": {"port": 443},
            }
        ],
        "signals": [
            {
                "signal_type": "external_finding_candidate",
                "summary": "Candidate requires verification",
                "details": {"severity": "medium"},
                "confidence": 0.7,
            }
        ],
        "relations": [
            {
                "relation_type": "exposes",
                "source_type": "host",
                "source_value": "target.example",
                "target_type": "service",
                "target_value": "https://target.example",
            }
        ],
    }
    tool = _tool(
        command=(sys.executable, "-c", f"print({json.dumps(json.dumps(payload))})")
    ).model_copy(
        update={
            "output_mode": "json",
            "result_projection": ExternalCliResultProjection(),
        }
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=LocalProcessRunner(timeout_seconds=10),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        limits={"available_providers": ["internal_service", "native_process"]},
    )
    task = TaskSpec(
        task_id="external-projection-task",
        objective="Run an external tool with a typed JSON result projection.",
        task_type="recon",
        capability_packs=(tool.pack_id,),
    )
    observation = registry.execute(
        run_id="run-external-projection",
        step=1,
        task=task,
        environment=environment,
        capability_id=tool.capability_id,
        arguments={"target": "https://target.example"},
    )
    assert observation.payload["projected_result"]["assets"][0]["asset_type"] == "host"
    from netsec_control_plane.runtime_v3_capability_results import normalize_observation

    normalized = normalize_observation(observation, project_id="project-a")
    assert normalized.result_kind == "external_cli_result"
    assert normalized.assets[0].value == "target.example"
    assert normalized.coverage[0].state == "observed"
    assert normalized.relations[0].relation_type == "exposes"
    assert any(
        item.signal_type == "external_finding_candidate"
        for item in normalized.signals
    )


def test_external_cli_projection_and_working_directory_are_validated() -> None:
    with pytest.raises(ValueError, match="result_projection requires output_mode=json"):
        ExternalCliToolSpec(
            capability_id="external.invalid.projection",
            description="Projection requires JSON output.",
            command=("tool",),
            scope_type="none",
            requires_scope=False,
            output_mode="text",
            result_projection=ExternalCliResultProjection(),
        )
    with pytest.raises(ValueError, match="working_directory"):
        ExternalCliToolSpec(
            capability_id="external.invalid.working-directory",
            description="Working directory cannot escape the task workspace.",
            command=("tool",),
            scope_type="none",
            requires_scope=False,
            working_directory="../outside",
        )


def test_remote_ssh_external_tool_is_unverified_not_missing_on_host() -> None:
    tool = _tool(command=("organizer-only-cli",))
    registry = build_domain_pack_registry(
        workspace=ROOT / "runtime" / "tmp-operator-test",
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        external_tools=(tool,),
        allowed_pack_ids=(tool.pack_id,),
    )
    environment = _remote_environment()
    task = TaskSpec(
        task_id="external-remote",
        objective="Use the organizer VM tool.",
        task_type="recon",
        capability_packs=(tool.pack_id,),
    )
    preflight = registry.preflight(task, environment)
    item = next(entry for entry in preflight if entry.capability_id == tool.capability_id)
    assert item.status == "unverified"
    assert "remote SSH provider" in item.reason
    resolution = registry.resolve(tool.capability_id, environment)
    assert resolution.available is True


def test_environment_profile_operator_overlay_merges_reloads_and_restores(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", raising=False)
    overlay = tmp_path / "environment-profiles.yaml"
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ENVIRONMENT_OPERATOR_PROFILES", str(overlay))
    store = EnvironmentProfileStore()
    baseline = len(load_runtime_v3_environment_profiles())
    update = OperatorEnvironmentProfileUpdate(
        profile=OperatorEnvironmentProfilePayload(
            title="Organizer Remote VM",
            description="Competition-provided Kali VM reached through a pre-approved SSH key.",
            kind=ExecutionEnvironmentKind.HYBRID,
            environment_id="runtime-v3-organizer-vm",
            network_policy="operator_trusted",
            filesystem_policy="run_workspace",
            supports_shell=True,
            supports_browser=False,
            supports_binary_execution=True,
            supports_long_running_process=True,
            supports_persistent_workspace=True,
            allowed_packs=("exec-whitebox", "recon"),
            available_providers=("internal_service", "native_process", "python_runtime"),
            limits={
                "approval_policy": "manual",
                "remote_shell": {
                    "host": "competition-vm.example",
                    "user": "competitor",
                    "port": 22,
                    "known_hosts_file": "/opt/netsec/known_hosts",
                    "identity_file": "/opt/netsec/id_ed25519",
                    "certificate_file": "/opt/netsec/id_ed25519-cert.pub",
                    "proxy_jump": "operator@bastion.example:2222",
                    "identities_only": True,
                    "remote_workspace": "/home/competitor/netsec",
                },
            },
        ),
        actor_id="test",
    )
    store.upsert("competition-remote-vm", update)
    profiles = dict(load_runtime_v3_environment_profiles())
    assert len(profiles) == baseline + 1
    remote = load_runtime_v3_environment_profile("competition-remote-vm")
    assert remote.title == "Organizer Remote VM"
    assert remote.limits["remote_shell"]["host"] == "competition-vm.example"
    assert remote.limits["remote_shell"]["proxy_jump"] == "operator@bastion.example:2222"
    assert remote.limits["remote_shell"]["certificate_file"] == "/opt/netsec/id_ed25519-cert.pub"
    assert remote.limits["remote_shell"]["identities_only"] is True
    assert remote.supports_browser is False
    update.profile = update.profile.model_copy(update={"title": "Organizer Remote VM v2"})
    store.upsert("competition-remote-vm", update)
    assert load_runtime_v3_environment_profile("competition-remote-vm").title == "Organizer Remote VM v2"
    duplicate = update.model_copy(
        update={
            "profile": update.profile.model_copy(
                update={"environment_id": "runtime-v3-organizer-vm"}
            )
        }
    )
    with pytest.raises(ValueError, match="already used"):
        store.upsert("competition-remote-vm-copy", duplicate)
    store.delete("competition-remote-vm")
    assert "competition-remote-vm" not in dict(load_runtime_v3_environment_profiles())


def test_environment_profile_store_readback_honors_its_instance_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", raising=False)
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ENVIRONMENT_OPERATOR_PROFILES", raising=False)
    store = EnvironmentProfileStore(tmp_path / "isolated-profiles.yaml")
    update = OperatorEnvironmentProfileUpdate(
        profile=OperatorEnvironmentProfilePayload(
            title="Isolated VM",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            environment_id="runtime-v3-isolated-store-fixture",
            allowed_packs=("recon",),
        ),
        actor_id="test",
    )
    response = store.upsert("isolated-store-profile", update)
    assert any(
        item.profile_id == "isolated-store-profile"
        and item.source == "operator"
        and item.allowed_packs == ("recon",)
        for item in response.profiles
    )
    assert store.delete("isolated-store-profile").profiles == store.list_profiles()


def test_environment_profile_rejects_inline_secret_fields() -> None:
    from netsec_execution_service import validate_runtime_v3_environment_profile

    with pytest.raises(ValueError, match="unexpected: password"):
        validate_runtime_v3_environment_profile(
            {
                "environment_id": "runtime-v3-remote-invalid",
                "kind": "hybrid",
                "limits": {
                    "remote_shell": {
                        "host": "vm.example",
                        "known_hosts_file": "/opt/netsec/known_hosts",
                        "password": "must-not-be-stored",
                    }
                },
            }
        )


def test_remote_shell_requires_hybrid_environment_kind() -> None:
    from netsec_execution_service import validate_runtime_v3_environment_profile

    with pytest.raises(ValueError, match="kind=hybrid"):
        validate_runtime_v3_environment_profile(
            {
                "environment_id": "runtime-v3-remote-wrong-kind",
                "kind": "platform_sandbox",
                "limits": {
                    "remote_shell": {
                        "host": "vm.example",
                        "known_hosts_file": "/opt/netsec/known_hosts",
                    }
                },
            }
        )


def test_external_cli_store_atomically_upserts_and_removes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "external-tools.yaml"
    monkeypatch.setenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", str(path))
    store = ExternalCliToolStore()
    store.upsert("external.fixture.inspect", OperatorExternalCliToolUpdate(tool=_tool(), actor_id="test"))
    assert path.is_file()
    loaded = load_external_cli_tools()
    assert [tool.capability_id for tool in loaded] == ["external.fixture.inspect"]
    assert store.response().tools[0].source == "operator"
    updated = _tool().model_copy(update={"title": "Updated operator CLI tool"})
    store.upsert(
        "external.fixture.inspect",
        OperatorExternalCliToolUpdate(tool=updated, actor_id="test"),
    )
    assert load_external_cli_tools()[0].title == "Updated operator CLI tool"
    store.delete("external.fixture.inspect")
    assert load_external_cli_tools() == ()
    path.write_text("schema_version: unsupported\ntools: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported external tool config schema"):
        load_external_cli_tools()


def test_committed_external_cli_registry_is_valid_and_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", raising=False)
    monkeypatch.delenv("NETSEC_RUNTIME_V3_OPERATOR_EXTERNAL_TOOLS", raising=False)
    assert load_external_cli_tools() == ()


def test_external_cli_import_merges_and_rejects_openapi_catalogs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "external-tools.yaml"
    monkeypatch.setenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", str(path))
    store = ExternalCliToolStore()
    first = _tool()
    second = _tool().model_copy(update={"capability_id": "external.fixture.second"})
    document = ExternalCliToolDocument(tools=(first,))
    response = store.import_tools(
        yaml.safe_dump(document.model_dump(mode="json"), sort_keys=False),
        replace=True,
        actor_id="test",
    )
    assert response.imported_count == 1
    assert response.created_count == 1
    assert response.replaced_count == 0
    assert response.removed_count == 0
    assert [tool.capability_id for tool in load_external_cli_tools()] == [first.capability_id]
    response = store.import_tools(
        json.dumps([second.model_dump(mode="json")]),
        replace=False,
        actor_id="test",
    )
    assert response.imported_count == 1
    assert response.created_count == 1
    assert [tool.capability_id for tool in load_external_cli_tools()] == [
        first.capability_id,
        second.capability_id,
    ]
    replaced = store.import_tools(
        json.dumps([first.model_copy(update={"title": "Replacement"}).model_dump(mode="json")]),
        replace=False,
        actor_id="test",
    )
    assert replaced.created_count == 0
    assert replaced.replaced_count == 1
    assert next(
        tool for tool in load_external_cli_tools() if tool.capability_id == first.capability_id
    ).title == "Replacement"
    with pytest.raises(ValueError, match="OpenAPI catalogs"):
        store.import_tools("openapi: 3.1.0\npaths: {}\n")
    with pytest.raises(ValueError, match="unsupported external CLI import schema"):
        store.import_tools("schema_version: unsupported/1\ntools: []\n")
    with pytest.raises(ValueError, match="contains no tools"):
        store.import_tools("tools: []\n")
    with pytest.raises(ValueError, match="capability_id values must be unique"):
        store.import_tools(
            yaml.safe_dump(
                {
                    "schema_version": "netsec.runtime_v3_external_tools/1",
                    "tools": [
                        first.model_dump(mode="json"),
                        first.model_dump(mode="json"),
                    ],
                }
            )
        )


def test_external_cli_store_readback_honors_its_instance_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    isolated = tmp_path / "isolated-operator.yaml"
    monkeypatch.delenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", raising=False)
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_OPERATOR_EXTERNAL_TOOLS",
        str(tmp_path / "unrelated.yaml"),
    )
    store = ExternalCliToolStore(isolated)
    response = store.import_tools(
        json.dumps([_tool().model_dump(mode="json")]),
    )
    assert response.imported_count == 1
    assert [item.tool.capability_id for item in response.tools] == [
        "external.fixture.inspect"
    ]
    assert [item.capability_id for item in store.enabled_tools()] == [
        "external.fixture.inspect"
    ]


def test_operator_config_routes_save_settings_and_refresh_tool_inventory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    overlay = tmp_path / "environment-profiles.yaml"
    external_path = tmp_path / "external-tools.yaml"
    monkeypatch.delenv("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", raising=False)
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ENVIRONMENT_OPERATOR_PROFILES", str(overlay))
    monkeypatch.setenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", str(external_path))
    client: TestClient = runtime_v3_client(tmp_path)
    schema = client.get("/openapi.json").json()
    assert "/runtime-v3/operator/environment-profiles" in schema["paths"]
    assert "/runtime-v3/operator/environment-profiles/{profile_id}/readiness" in schema["paths"]
    assert "/runtime-v3/operator/external-tools" in schema["paths"]
    assert "/runtime-v3/operator/external-tools:import" in schema["paths"]
    initial = client.get("/runtime-v3/operator/environment-profiles")
    assert initial.status_code == 200, initial.text
    profile_payload = {
        "profile": {
            "title": "Organizer VM",
            "description": "Operator-configured competition VM.",
            "kind": "hybrid",
            "environment_id": "runtime-v3-organizer-vm",
            "network_policy": "operator_trusted",
            "filesystem_policy": "run_workspace",
            "supports_shell": True,
            "supports_browser": False,
            "supports_binary_execution": True,
            "supports_long_running_process": True,
            "supports_persistent_workspace": True,
            "allowed_packs": ["exec-whitebox"],
            "available_providers": ["internal_service", "native_process"],
            "limits": {
                "approval_policy": "manual",
                "remote_shell": {
                    "host": "organizer.example",
                    "user": "competitor",
                    "known_hosts_file": "/opt/netsec/known_hosts",
                    "identity_file": "/opt/netsec/id_ed25519",
                    "remote_workspace": "/home/competitor/netsec",
                },
            },
        },
        "actor_id": "operator",
        "reason": "add competition vm",
    }
    saved_profile = client.put(
        "/runtime-v3/operator/environment-profiles/organizer-vm",
        json=profile_payload,
    )
    assert saved_profile.status_code == 200, saved_profile.text
    assert any(
        item["profile_id"] == "organizer-vm"
        and item["remote_access"] == "ssh_remote_vm"
        for item in saved_profile.json()["profiles"]
    )
    readiness = client.get(
        "/runtime-v3/operator/environment-profiles/organizer-vm/readiness"
    )
    assert readiness.status_code == 200, readiness.text
    readiness_payload = readiness.json()
    assert readiness_payload["profile_id"] == "organizer-vm"
    assert readiness_payload["status"] == "unverified"
    process_check = next(
        item
        for item in readiness_payload["checks"]
        if item["check_id"] == "process_runner"
    )
    assert process_check["provider"] == "ssh_remote"
    assert process_check["status"] == "unverified"
    tool = _tool()
    saved_tool = client.put(
        f"/runtime-v3/operator/external-tools/{tool.capability_id}",
        json={
            "tool": tool.model_dump(mode="json"),
            "actor_id": "operator",
            "reason": "add organizer cli",
        },
    )
    assert saved_tool.status_code == 200, saved_tool.text
    assert saved_tool.json()["tools"][0]["tool"]["capability_id"] == tool.capability_id
    inventory = client.get("/tool-inventory").json()
    external_item = next(
        item for item in inventory["items"] if item["item_id"] == tool.capability_id
    )
    assert external_item["layer"] == "external_cli"
    assert external_item["availability"] == "external_environment"
    assert inventory["metrics"]["external_cli_total"] == 1
    scoped_inventory = client.get(
        "/tool-inventory?environment_profile=kali-full"
    ).json()
    assert scoped_inventory["environment_profile"] == "kali-full"
    scoped_web = next(
        item for item in scoped_inventory["items"] if item["item_id"] == "web.http.request"
    )
    assert isinstance(scoped_web["dependencies"], list)
    assert scoped_web["dependencies"]
    probe = client.post(
        "/runtime-v3/operator/external-tools:probe",
        json={
            "tool": tool.model_dump(mode="json"),
            "environment_profile": "kali-full",
        },
    )
    assert probe.status_code == 200, probe.text
    assert probe.json()["available"] is True
    deleted = client.delete(
        f"/runtime-v3/operator/external-tools/{tool.capability_id}"
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["tools"] == []
    imported = client.post(
        "/runtime-v3/operator/external-tools:import",
        json={
            "content": json.dumps([tool.model_dump(mode="json")]),
            "replace": False,
            "actor_id": "operator",
            "reason": "import organizer tools",
        },
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["imported_count"] == 1
    assert imported.json()["tools"][0]["tool"]["capability_id"] == tool.capability_id


def test_runtime_manager_catalog_includes_operator_external_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    external_path = tmp_path / "external-tools.yaml"
    monkeypatch.setenv("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", str(external_path))
    store = ExternalCliToolStore()
    store.upsert("external.fixture.inspect", OperatorExternalCliToolUpdate(tool=_tool()))
    from netsec_control_plane.runtime_v3_execution import RuntimeV3RunManager
    from agent.runtime import RuntimeV3SQLiteStore

    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    attach_external_tool_provider(manager, lambda _task=None: store.enabled_tools())
    catalog = manager.catalog()
    pack_ids = {pack.pack_id for pack in catalog.capability_packs}
    assert "external-fixture" in pack_ids
    pack = next(item for item in catalog.capability_packs if item.pack_id == "external-fixture")
    assert any(item.capability_id == "external.fixture.inspect" for item in pack.capabilities)
    from netsec_control_plane.runtime_v3_resource_inventory import (
        ResourceInventory,
        default_project_resource_policy,
    )

    inventory = ResourceInventory.from_catalog(catalog)
    assert "external-fixture" in inventory.capability_packs
    default_policy = default_project_resource_policy(inventory)
    assert "external-fixture" not in default_policy.capability_packs.ids
    assert manager._external_tool_provider(None)[0].capability_id == "external.fixture.inspect"
    manager.store.close()
