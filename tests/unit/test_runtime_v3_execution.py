from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import (  # noqa: E402
    AdapterRegistry,
    ArtifactStore,
    CapabilityRegistry,
    ContainerProcessRunner,
    EvidenceLedger,
    InMemoryApprovalGate,
    LocalProcessRunner,
    LeaseConflict,
    PolicyEngine,
    RunIdentityConflict,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    ModelProviderAdapter,
    OperationStatus,
    SustainedOperationPolicy,
)
from agent.kernel.errors import ModelProtocolError  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3ExecutionOutcome,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_execution_service import (  # noqa: E402
    TargetMaterialization,
    create_browser_driver,
    create_process_runner,
    ephemeral_execution_boundary_reason,
    process_provider_kind,
)
from netsec_control_plane.runtime_v3_bundle import mcp_effect_class  # noqa: E402
from netsec_control_plane.mcp_config import (  # noqa: E402
    MCPConnectorStatus,
    MCPToolSchemaStatus,
)
from netsec_control_plane.runtime_v3_model_runtime import (  # noqa: E402
    OpenAICompatibleModelCall,
    parse_json_object as _parse_json_object,
)
from agent.providers.model_tools import (  # noqa: E402
    capability_tool_name,
    native_action_tools,
    provider_tool_parameters,
)
from netsec_control_plane.runtime_v3_verification import (  # noqa: E402
    ModelBackedJudge,
    ModelBackedOutcomeVerifier,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    ActionErrorCode,
    AgentAction,
    CapabilityDescriptor,
    CapabilityPreflightItem,
    CapabilityProviderKind,
    Claim,
    ContextWorkboard,
    EvidenceRef,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    JudgeDecision,
    ManagedTargetSpec,
    EvaluatorContract,
    EvaluatorFeedback,
    EvaluatorResponseContract,
    ModelVisibleContext,
    ModelVisibleEvaluatorFeedback,
    Observation,
    OutcomeContract,
    OutcomeKind,
    SubmissionContract,
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
    TaskAdapterSpec,
    TerminationContract,
    TerminationReason,
    VerificationResult,
)


def _native_tool_result(
    name: str,
    arguments: dict[str, object] | None = None,
    *,
    content: str = "",
    usage: dict[str, int] | None = None,
    call_id: str = "call_fixture",
) -> SimpleNamespace:
    call = {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments or {}, separators=(",", ":")),
        },
    }
    return SimpleNamespace(
        message={"content": content, "tool_calls": [call]},
        tool_calls=(call,),
        usage=dict(usage or {}),
    )


class QueueModel:
    def __init__(self) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="fixture returned a stable marker",
                evidence_refs=("evidence-fixture",),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="evidence captured"),
        ]

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del context, capabilities
        return self.actions.pop(0)


class BlockingModel(QueueModel):
    def __init__(self, entered: threading.Event, release: threading.Event) -> None:
        super().__init__()
        self.entered = entered
        self.release = release
        self.calls = 0

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del context, capabilities
        self.calls += 1
        if self.calls == 2:
            self.entered.set()
            assert self.release.wait(timeout=10)
        return self.actions.pop(0)


class FinishModel:
    def decide(self, context, capabilities) -> AgentAction:
        del context, capabilities
        return AgentAction(kind=ActionKind.FINISH, finish_reason="resumed")


class ApprovalModel(QueueModel):
    def __init__(self) -> None:
        super().__init__()
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
            AgentAction(kind=ActionKind.ASK, question="Approve the mutation."),
        ]


class FixtureTools:
    def capabilities_for_task(self, task):
        del task
        return (
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("web", "fixture"),
                description="Read fixture evidence.",
                scope_type="none",
                requires_scope=False,
            ),
        )

    def execute(self, run_id, step, action, task) -> Observation:
        del action
        evidence = EvidenceRef(
            evidence_id="evidence-fixture",
            observation_id=f"obs-{run_id}-fixture",
            target=task.target,
            kind="fixture",
            summary="stable marker",
        )
        return Observation(
            observation_id=evidence.observation_id,
            run_id=run_id,
            step=step,
            kind="fixture",
            summary="stable marker",
            target=task.target,
            evidence_refs=(evidence,),
            payload={"marker": "stable"},
        )


class FixtureVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(
            status="accepted",
            evidence_refs=("evidence-fixture",),
        )


class FixtureJudge:
    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="fixture evidence supports the exact claim",
            evidence_refs=claim.evidence_refs,
            judge_id="fixture-judge",
        )


def _bundle(model=None) -> RuntimeV3ExecutionBundle:
    return RuntimeV3ExecutionBundle(
        model=model or QueueModel(),
        tools=FixtureTools(),
        capabilities=FixtureTools().capabilities_for_task(None),
        verifier=FixtureVerifier(),
        judge=FixtureJudge(),
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(),
    )


def test_default_v3_manager_runs_same_kernel_bundle_to_terminal_report(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        project_id="eng-1",
        objective="Read the fixture and report only what the evidence proves.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )

    outcome = manager.run_sync(
        request,
        run_id="v3-default",
        bundle_factory=lambda task, run: _bundle(),
    )

    assert outcome.status == RunStatus.SUCCEEDED
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count == 1
    assert outcome.report_status == "final"
    view = RuntimeV3ViewModelProjector().project("v3-default", manager.store)
    assert view.summary.project_id == "eng-1"
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.report.status == "final"
    manager.store.close()


def test_model_json_parser_accepts_fenced_action_and_rejects_plain_text() -> None:
    assert _parse_json_object(
        '```json\n{"kind":"finish","finish_reason":"ok"}\n```'
    ) == {"kind": "finish", "finish_reason": "ok"}

    with pytest.raises(ModelProtocolError, match="JSON"):
        _parse_json_object("not json")


def test_model_json_parser_repairs_safe_llm_json_syntax() -> None:
    raw = (
        '{"kind":"observation","observation":"line one\nline two","evidence_refs":[],}'
    )
    assert _parse_json_object(raw) == {
        "kind": "observation",
        "observation": "line one\nline two",
        "evidence_refs": [],
    }


def test_openai_compatible_model_call_persists_identity_usage_and_cost() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result(
                "finish",
                {"message": "done"},
                usage={
                    "prompt_tokens": 1_000,
                    "cached_prompt_tokens": 600,
                    "uncached_prompt_tokens": 400,
                    "completion_tokens": 100,
                },
            )

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        cost_estimator=lambda provider, model, prompt, completion, cached: 0.125,
    )
    action = call(
        ModelVisibleContext(
            run_id="run-cost",
            step=1,
            objective="Finish the fixture.",
            task_type="benchmark",
        ),
        (),
    )

    assert action == {"kind": "finish", "finish_reason": "done"}
    assert calls
    tool_names = {
        item["function"]["name"] for item in calls[0]["tools"]
    }
    assert {"submit_solution", "finish", "reflect"} <= tool_names
    assert calls[0]["tool_choice"] == "auto"
    assert "native tool calling" in calls[0]["messages"][0]["content"].casefold()
    assert "stable task contract" in calls[0]["messages"][0]["content"].casefold()
    assert '"objective"' in calls[0]["messages"][0]["content"]
    assert '"outcome_kind"' in calls[0]["messages"][0]["content"]
    assert '"requires_official_submission"' in calls[0]["messages"][0]["content"]
    assert "findings are intermediate work" in calls[0]["messages"][0]["content"]
    assert "official flag/solution/proof" in calls[0]["messages"][0]["content"]
    assert '"objective"' not in calls[0]["messages"][1]["content"]
    assert {
        key: call.last_usage[key]
        for key in (
            "provider",
            "model",
            "prompt_tokens",
            "cached_prompt_tokens",
            "uncached_prompt_tokens",
            "completion_tokens",
            "estimated_cost_usd",
        )
    } == {
        "provider": "fixture-provider",
        "model": "fixture-model",
        "prompt_tokens": 1_000,
        "cached_prompt_tokens": 600,
        "uncached_prompt_tokens": 400,
        "completion_tokens": 100,
        "estimated_cost_usd": 0.125,
    }
    assert call.last_usage["usage_recorded_at"]

    general_call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        cost_estimator=lambda provider, model, prompt, completion, cached: 0.125,
    )
    general_call(
        ModelVisibleContext(
            run_id="run-general",
            step=1,
            objective="Finish the fixture.",
            task_type="general",
        ),
        (),
    )
    assert "submit_solution" not in {
        item["function"]["name"] for item in calls[-1]["tools"]
    }


def test_model_visible_tool_catalog_exposes_command_effect_classes(
    tmp_path: Path,
) -> None:
    from agent.tools.domain_packs import build_domain_pack_registry

    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    registry = build_domain_pack_registry(workspace=tmp_path)
    task = TaskSpec(
        task_id="task-command-effects",
        objective="Identify the safest read-only HTTP capability.",
        task_type="general",
        target="https://target.test",
        capability_packs=("exec-whitebox", "web-api"),
    )

    call(
        ModelVisibleContext(
            run_id="run-command-effects",
            step=1,
            objective=task.objective,
            target=task.target,
            task_type=task.task_type,
        ),
        registry.capabilities_for_task(task),
    )

    system = str(calls[0]["messages"][0]["content"])
    marker = "Professional command catalog (not an installation guarantee; verify availability in the active execution environment and prefer the structured capability pack when one exists):\n"
    assert marker in system
    commands = {
        item["name"]: item
        for item in json.loads(system.split(marker, 1)[1])
    }
    assert commands["whatweb"]["effect_class"] == "read_only"
    assert commands["wget"]["effect_class"] == "external_side_effect"
    assert commands["curl"]["effect_class"] == "external_side_effect"
    assert "effect_class" in system
    assert "web.http.request" in system
    assert "evidence artifacts" in system


def test_model_prompt_matches_ephemeral_and_workspace_lifecycle_boundaries() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    call(
        ModelVisibleContext(
            run_id="run-ephemeral-prompt",
            step=1,
            objective="Solve the disposable challenge.",
            target="tcp://172.20.0.2:1337",
            target_lifecycle="ephemeral",
            task_type="ctf",
        ),
        (),
    )
    call(
        ModelVisibleContext(
            run_id="run-workspace-prompt",
            step=1,
            objective="Analyze the workspace source.",
            target="",
            target_lifecycle="persistent",
            task_type="reverse",
        ),
        (),
    )

    ephemeral_system = str(calls[0]["messages"][0]["content"])
    workspace_system = str(calls[1]["messages"][0]["content"])
    assert "platform-managed ephemeral target" in ephemeral_system
    assert "Do not spend turns manufacturing per-action baseline" in ephemeral_system
    assert "do not call python.execute" not in ephemeral_system
    assert "workspace-centered" in workspace_system
    assert "per-action baseline, rollback or readback" in workspace_system


def test_model_provider_adapter_preserves_usage_without_native_tool_call() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return SimpleNamespace(
                message={"content": "plain text is not an action"},
                tool_calls=(),
                usage={
                    "prompt_tokens": 20,
                    "cached_prompt_tokens": 5,
                    "uncached_prompt_tokens": 15,
                    "completion_tokens": 3,
                },
            )

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        cost_estimator=lambda provider, model, prompt, completion, cached: 0.25,
    )
    adapter = ModelProviderAdapter(call=call, max_attempts=1)

    with pytest.raises(ModelProtocolError, match="native tool call"):
        adapter.decide(
            ModelVisibleContext(
                run_id="run-protocol-usage",
                step=1,
                objective="Finish the fixture.",
            ),
            (),
        )

    assert adapter.last_usage["prompt_tokens"] == 20
    assert adapter.last_usage["completion_tokens"] == 3
    assert adapter.last_usage["estimated_cost_usd"] == 0.25


def test_model_call_keeps_dynamic_state_out_of_the_cache_prefix() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    for step in (1, 2):
        call(
            ModelVisibleContext(
                run_id="run-cache",
                step=step,
                objective="Keep the stable task prefix identical.",
                task_type="benchmark",
                latest_observations=({"summary": f"step-{step}"},),
                guidance=(f"dynamic guidance {step}",),
                workboard=ContextWorkboard(
                    capability_health=(
                        CapabilityPreflightItem(
                            capability_id="fixture.read",
                            status="available",
                        ),
                        CapabilityPreflightItem(
                            capability_id="fixture.missing",
                            status="unavailable",
                            reason="required binary is not installed",
                        ),
                    )
                ),
            ),
            (
                CapabilityDescriptor(
                    capability_id="fixture.read",
                    description="Read a fixture.",
                ),
            ),
        )

    assert calls[0]["messages"][0] == calls[1]["messages"][0]
    assert calls[0]["messages"][1] != calls[1]["messages"][1]
    assert calls[0]["tools"] == calls[1]["tools"]
    assert "fixture.read" in json.dumps(calls[0]["tools"])
    assert '"tools"' not in calls[0]["messages"][-1]["content"]
    assert "dynamic guidance" not in calls[0]["messages"][0]["content"]
    assert "dynamic guidance 1" in calls[0]["messages"][1]["content"]
    assert "dynamic guidance 2" in calls[1]["messages"][1]["content"]
    assert "stable task prefix" not in calls[0]["messages"][1]["content"]
    assert '"unavailable_tools"' in calls[0]["messages"][1]["content"]
    assert "fixture.missing" in calls[0]["messages"][1]["content"]
    current_state = _parse_json_object(
        calls[0]["messages"][1]["content"].removeprefix("Current state: ")
    )
    assert [item["name"] for item in current_state["unavailable_tools"]] == [
        "fixture.missing"
    ]


def test_native_capability_catalog_changes_only_provider_tools() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    context = ModelVisibleContext(
        run_id="run-catalog-cache",
        step=1,
        objective="Keep the task program cacheable.",
        task_type="web",
    )
    call(
        context,
        (
            CapabilityDescriptor(
                capability_id="fixture.alpha",
                description="Inspect alpha.",
            ),
        ),
    )
    call(
        context,
        (
            CapabilityDescriptor(
                capability_id="fixture.beta",
                description="Inspect beta.",
            ),
        ),
    )

    messages_a = calls[0]["messages"]
    messages_b = calls[1]["messages"]
    assert isinstance(messages_a, list)
    assert isinstance(messages_b, list)
    assert messages_a[0] == messages_b[0]
    tools_a = json.dumps(calls[0]["tools"], sort_keys=True)
    tools_b = json.dumps(calls[1]["tools"], sort_keys=True)
    assert tools_a != tools_b
    assert "fixture.alpha" in tools_a
    assert "fixture.alpha" not in tools_b
    assert "fixture.beta" in tools_b


def test_model_prompt_separates_workspace_reads_from_artifact_reads() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    call(
        ModelVisibleContext(
            run_id="run-read-contract",
            step=0,
            objective="Read a workspace material and a persisted artifact.",
            task_type="osint",
        ),
        (),
    )

    system_prompt = str(calls[0]["messages"][0]["content"])
    assert "whitebox.file.read" in system_prompt
    assert "artifact.read accepts only the exact persisted `ref`" in system_prompt
    assert "workspace-relative paths for cwd/path arguments" in system_prompt
    assert "never a workspace path" in system_prompt
    assert "Make one call by default" in system_prompt
    assert "up to two ordered independent calls" in system_prompt


def test_model_call_projects_action_history_as_assistant_messages() -> None:
    calls: list[list[dict[str, str]]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            calls.append(messages)
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    call(
        ModelVisibleContext(
            run_id="run-action-history",
            step=1,
            objective="Preserve the model trajectory.",
            history=(
                {
                    "entry_type": "action",
                    "step": 0,
                    "kind": "tool",
                    "content": (
                        '{"kind":"tool","tool_id":"shell.exec",'
                        '"arguments":{"command":"id"},'
                        '"evidence_refs":["evidence-platform-only"]}'
                    ),
                },
                {
                    "entry_type": "observation",
                    "step": 0,
                    "kind": "shell_result",
                    "status": "ok",
                    "summary": "completed",
                    "artifact_ref": "artifact-shell-1",
                },
            ),
        ),
        (),
    )

    roles = [item["role"] for item in calls[0]]
    assert roles[1:4] == ["assistant", "tool", "user"]
    call = calls[0][1]["tool_calls"][0]
    assert call["function"]["name"].startswith("cap__shell_exec_")
    assert _parse_json_object(call["function"]["arguments"]) == {"command": "id"}
    assert calls[0][2]["tool_call_id"] == call["id"]
    observation = _parse_json_object(calls[0][2]["content"])
    assert observation["summary"] == "completed"
    assert observation["artifact_ref"] == "artifact-shell-1"
    rendered = json.dumps(calls[0])
    assert "evidence_refs" not in rendered
    assert "entry_type" not in rendered


def test_model_prompt_exposes_professional_tools_without_private_dsl() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    call(
        ModelVisibleContext(
            run_id="run-tool-catalog",
            step=1,
            objective="Assess the target.",
            target="https://target.test",
            task_type="web",
        ),
        (
            CapabilityDescriptor(
                capability_id="shell.exec",
                description="Run a raw shell command.",
                input_schema={
                    "command": {"type": "string", "required": True},
                    "timeout": {"type": "integer", "required": False},
                    "session_id": {"type": "string", "required": False},
                    "cleanup_for": {"type": "string", "required": False},
                },
                metadata={
                    "tool_catalog": (
                        {
                            "name": "nmap",
                            "domain": "network",
                            "usage": "use nmap --help",
                        },
                    )
                },
            ),
        ),
    )

    prompt = str(calls[0]["messages"])
    tools = calls[0]["tools"]
    assert isinstance(tools, list)
    assert "nmap --help" in prompt
    shell_tool = next(
        item
        for item in tools
        if item["function"]["name"].startswith("cap__shell_exec_")
    )
    assert shell_tool["function"]["description"].startswith("shell.exec:")
    assert shell_tool["function"]["parameters"] == {
        "type": "object",
        "properties": {
            "command": {"type": "string"},
            "timeout": {"type": "integer"},
        },
        "required": ["command"],
        "additionalProperties": False,
    }
    for internal in (
        "session_id",
        "cleanup_for",
        "mutation_id",
        "obligation_id",
        "claim_repair",
        "evidence_refs",
    ):
        assert internal not in str(calls[0])


def test_native_tool_calls_map_to_canonical_actions() -> None:
    responses = iter(
        (
            _native_tool_result(
                capability_tool_name("shell.exec"),
                {"command": "id"},
            ),
            _native_tool_result("finish", {"message": "done"}),
            _native_tool_result("reflect", {"reflection": "continue"}),
            _native_tool_result("submit_solution", {"solution": "flag{ok}"}),
        )
    )

    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return next(responses)

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    context = ModelVisibleContext(
        run_id="run-alias",
        step=1,
        objective="Run a command.",
        task_type="benchmark",
    )
    capabilities = (
        CapabilityDescriptor(capability_id="shell.exec", description="Run a command."),
    )

    tool = call(context, capabilities)
    finish = call(context, capabilities)
    reflect = call(context, capabilities)
    submit = call(context, capabilities)

    assert tool == {
        "kind": "tool",
        "tool_id": "shell.exec",
        "arguments": {"command": "id"},
    }
    assert finish == {"kind": "finish", "finish_reason": "done"}
    assert reflect == {"kind": "reflect", "reflection": "continue"}
    assert submit == {"kind": "submit_solution", "solution": "flag{ok}"}


def test_native_model_projects_serialized_evaluator_feedback_after_rejection() -> None:
    captured: list[list[dict[str, object]]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            captured.append(messages)
            return _native_tool_result(
                "submit_solution",
                {"solution": "flag{corrected}"},
            )

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    context = ModelVisibleContext(
        run_id="run-evaluator-retry",
        step=2,
        objective="Submit the corrected evaluator proof.",
        task_type="benchmark",
        latest_evaluator_feedback=ModelVisibleEvaluatorFeedback(
            status="rejected",
            message="flag rejected",
        ),
    )

    action = call(context, ())

    assert action == {
        "kind": "submit_solution",
        "solution": "flag{corrected}",
    }
    state_text = str(captured[0][-1]["content"])
    state = json.loads(state_text.split("Current state: ", 1)[1])
    assert state["evaluator_feedback"]["status"] == "rejected"
    assert state["evaluator_feedback"]["message"] == "flag rejected"


def test_parallel_native_capability_calls_are_drained_before_next_model_call() -> None:
    first_call = _native_tool_result(
        capability_tool_name("fixture.read"),
        {"slot": 1},
        call_id="call_1",
    ).tool_calls[0]
    second_call = _native_tool_result(
        capability_tool_name("fixture.other"),
        {"slot": 2},
        call_id="call_2",
    ).tool_calls[0]
    batch = SimpleNamespace(
        message={"content": "", "tool_calls": [first_call, second_call]},
        tool_calls=(first_call, second_call),
        usage={
            "prompt_tokens": 100,
            "cached_prompt_tokens": 80,
            "uncached_prompt_tokens": 20,
            "completion_tokens": 4,
        },
    )
    finish = _native_tool_result(
        "finish",
        {"message": "done"},
        usage={"prompt_tokens": 50, "completion_tokens": 2},
        call_id="call_3",
    )
    responses = iter((batch, finish))
    provider_calls = 0

    class Provider:
        def chat(self, messages, **kwargs):
            nonlocal provider_calls
            del messages, kwargs
            provider_calls += 1
            return next(responses)

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    context = ModelVisibleContext(
        run_id="run-parallel-tools",
        step=1,
        objective="Drain a capability batch.",
        task_type="web",
    )
    capabilities = (
        CapabilityDescriptor(capability_id="fixture.read", description="Read."),
        CapabilityDescriptor(capability_id="fixture.other", description="Other."),
    )

    first = call(context, capabilities)
    first_invocation = call.last_model_invocation
    second = call(context, capabilities)
    second_invocation = call.last_model_invocation
    second_usage = dict(call.last_usage)
    provider_calls_after_batch = provider_calls
    final = call(context, capabilities)

    assert first == {
        "kind": "tool",
        "tool_id": "fixture.read",
        "arguments": {"slot": 1},
    }
    assert second == {
        "kind": "tool",
        "tool_id": "fixture.other",
        "arguments": {"slot": 2},
    }
    assert final == {"kind": "finish", "finish_reason": "done"}
    assert first_invocation is True
    assert second_invocation is False
    assert second_usage == {}
    assert provider_calls_after_batch == 1
    assert provider_calls == 2
    assert call.last_model_invocation is True
    assert call.last_usage["prompt_tokens"] == 50


def test_mixed_native_batch_drains_in_order_and_queues_are_run_scoped() -> None:
    tool_call = _native_tool_result(
        capability_tool_name("fixture.read"),
        {"slot": 1},
        call_id="call_1",
    ).tool_calls[0]
    control_call = _native_tool_result(
        "record_observation",
        {"observation": "evidence confirms the finding"},
        call_id="call_2",
    ).tool_calls[0]
    mixed = SimpleNamespace(
        message={"content": "", "tool_calls": [tool_call, control_call]},
        tool_calls=(tool_call, control_call),
        usage={"prompt_tokens": 90, "cached_prompt_tokens": 70, "completion_tokens": 3},
    )
    other_run_finish = _native_tool_result(
        "finish",
        {"message": "other run done"},
        call_id="call_other",
    )
    responses = iter((mixed, other_run_finish))
    provider_calls = 0

    class Provider:
        def chat(self, messages, **kwargs):
            nonlocal provider_calls
            del messages, kwargs
            provider_calls += 1
            return next(responses)

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    run_a = ModelVisibleContext(
        run_id="run-a",
        step=1,
        objective="Mixed batch.",
        task_type="web",
    )
    run_b = ModelVisibleContext(
        run_id="run-b",
        step=1,
        objective="Independent run.",
        task_type="general",
    )
    capabilities = (
        CapabilityDescriptor(capability_id="fixture.read", description="Read."),
    )

    first = call(run_a, capabilities)
    other = call(run_b, ())
    queued = call(run_a, capabilities)

    assert first["kind"] == "tool"
    assert other == {"kind": "finish", "finish_reason": "other run done"}
    assert queued == {
        "kind": "observation",
        "observation": "evidence confirms the finding",
    }
    assert provider_calls == 2


def test_kernel_executes_parallel_capability_batch_without_fake_model_calls(
    tmp_path: Path,
) -> None:
    class CountingTools:
        def __init__(self) -> None:
            self.executions = 0

        def capabilities_for_task(self, task):
            del task
            return (
                CapabilityDescriptor(
                    capability_id="fixture.read",
                    domains=("fixture",),
                    description="Read fixture.",
                ),
            )

        def execute(self, run_id, step, action, task) -> Observation:
            del action
            self.executions += 1
            return Observation(
                observation_id=f"obs-{run_id}-{self.executions}",
                run_id=run_id,
                step=step,
                kind="fixture",
                summary=f"fixture result {self.executions}",
                target=task.target,
            )

    class AcceptedVerifier:
        def verify(self, task, action, observations) -> VerificationResult:
            del task, action, observations
            return VerificationResult(status="accepted")

    first_call = _native_tool_result(
        capability_tool_name("fixture.read"),
        {"slot": 1},
        call_id="call_1",
    ).tool_calls[0]
    second_call = _native_tool_result(
        capability_tool_name("fixture.read"),
        {"slot": 2},
        call_id="call_2",
    ).tool_calls[0]
    batch = SimpleNamespace(
        message={"content": "", "tool_calls": [first_call, second_call]},
        tool_calls=(first_call, second_call),
        usage={
            "prompt_tokens": 100,
            "cached_prompt_tokens": 80,
            "uncached_prompt_tokens": 20,
            "completion_tokens": 4,
        },
    )
    finish = _native_tool_result(
        "finish",
        {"message": "done"},
        usage={"prompt_tokens": 40, "cached_prompt_tokens": 20, "completion_tokens": 2},
        call_id="call_3",
    )
    responses = iter((batch, finish))
    provider_calls = 0

    class Provider:
        def chat(self, messages, **kwargs):
            nonlocal provider_calls
            del messages, kwargs
            provider_calls += 1
            return next(responses)

    tools = CountingTools()
    model = ModelProviderAdapter(
        call=OpenAICompatibleModelCall(
            Provider(),
            provider_identity="fixture-provider",
            model_identity="fixture-model",
        ),
        max_attempts=1,
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    bundle = RuntimeV3ExecutionBundle(
        model=model,
        tools=tools,
        capabilities=tools.capabilities_for_task(None),
        verifier=AcceptedVerifier(),
        judge=FixtureJudge(),
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(),
    )

    outcome = manager.run_sync(
        RuntimeV3RunRequest(
            objective="Execute an independent capability batch.",
            target="https://target.test",
            max_steps=6,
        ),
        run_id="parallel-kernel",
        bundle_factory=lambda task, request: bundle,
    )
    view = RuntimeV3ViewModelProjector().project("parallel-kernel", store)

    assert outcome.status == RunStatus.SUCCEEDED
    assert tools.executions == 2
    assert provider_calls == 2
    assert view.summary.turn_count == 3
    assert view.summary.model_calls == 2
    assert view.summary.contract_failure_count == 0
    store.close()


def test_provider_tool_parameters_preserve_declared_json_schema_semantics() -> None:
    parameters = provider_tool_parameters(
        {
            "type": "object",
            "properties": {
                "payload": {"type": "string"},
                "optional": {"type": "integer"},
                "session_id": {"type": "string"},
            },
            "required": ["payload", "session_id"],
            "additionalProperties": True,
        }
    )
    assert parameters == {
        "type": "object",
        "properties": {
            "payload": {"type": "string"},
            "optional": {"type": "integer"},
        },
        "required": ["payload"],
        "additionalProperties": True,
    }


def test_model_cannot_reintroduce_platform_dsl_fields() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return _native_tool_result(
                capability_tool_name("shell.exec"),
                {
                    "command": "id",
                    "session_id": "private",
                    "baseline_observation_id": "obs-private",
                },
            )

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )

    with pytest.raises(
        ModelProtocolError,
        match="baseline_observation_id.*session_id|session_id.*baseline_observation_id",
    ):
        call(
            ModelVisibleContext(
                run_id="run-dsl-reject",
                step=1,
                objective="Run a command.",
                task_type="general",
            ),
            (
                CapabilityDescriptor(
                    capability_id="shell.exec",
                    description="Run a command.",
                ),
            ),
        )


def test_model_no_longer_accepts_json_action_envelopes() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return SimpleNamespace(
                message={
                    "content": '{"kind":"finish","finish_reason":"done"}'
                },
                tool_calls=(),
                usage={},
            )

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    with pytest.raises(ModelProtocolError, match="native tool call"):
        call(
            ModelVisibleContext(
                run_id="run-json-rejected",
                step=1,
                objective="Finish without a custom envelope.",
                task_type="general",
            ),
            (),
        )


def test_model_rejects_unknown_and_oversized_native_batches() -> None:
    unknown = _native_tool_result("not-a-tool", {}, call_id="call_1")
    too_many_calls = tuple(
        _native_tool_result(
            "finish",
            {"message": f"many-{index}"},
            call_id=f"call_many_{index}",
        ).tool_calls[0]
        for index in range(9)
    )
    responses = iter(
        (
            unknown,
            SimpleNamespace(
                message={"content": "", "tool_calls": list(too_many_calls)},
                tool_calls=too_many_calls,
                usage={},
            ),
        )
    )

    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return next(responses)

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    context = ModelVisibleContext(
        run_id="run-native-errors",
        step=1,
        objective="Validate native calls.",
        task_type="general",
    )
    with pytest.raises(ModelProtocolError, match="unknown model tool"):
        call(context, ())
    with pytest.raises(ModelProtocolError, match="too many native tool calls"):
        call(context, ())


def test_model_call_uses_an_append_only_history_prefix() -> None:
    import tiktoken

    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    observations = tuple(
        {"summary": f"observation-{index}", "output_excerpt": "x" * 400}
        for index in range(12)
    )
    for count in range(1, 33):
        call(
            ModelVisibleContext(
                run_id="run-cache-history",
                step=count,
                objective="Keep an append-only cache prefix.",
                task_type="benchmark",
                history=observations[:count],
            ),
            (
                CapabilityDescriptor(
                    capability_id="fixture.read",
                    description="Read a fixture.",
                ),
            ),
        )

    prompts = [
        json.dumps(
            {
                "tools": call_row.get("tools"),
                "messages": call_row["messages"],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for call_row in calls
    ]
    encoding = tiktoken.get_encoding("cl100k_base")
    cached_tokens = 0
    total_tokens = 0
    for index, current in enumerate(prompts):
        total_tokens += len(encoding.encode(current))
        if index == 0:
            continue
        previous = prompts[index - 1]
        common = 0
        for left, right in zip(previous, current):
            if left != right:
                break
            common += 1
        cached_tokens += len(encoding.encode(current[:common]))
    assert cached_tokens / total_tokens >= 0.9


def test_model_call_native_tool_history_is_append_only_and_cacheable() -> None:
    import tiktoken

    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    capabilities = tuple(
        CapabilityDescriptor(
            capability_id=f"fixture.tool_{index:02d}",
            description=(
                "Inspect a bounded fixture input and return a structured "
                "observation for the current security task."
            ),
            input_schema={
                "target": {"type": "string", "description": "Authorized target URL"},
                "value": {
                    "type": "string",
                    "description": "Optional input value to inspect",
                },
            },
        )
        for index in range(37)
    )
    history_rows: list[dict[str, object]] = []
    evidence_pointers = tuple(
        {
            "kind": "http_response",
            "target": "https://target.test/very/long/path/for/cache-boundary",
            "summary": f"evidence-{index} " + ("x" * 148),
            "artifact_available": True,
            "artifact_ref": f"artifact-{index}",
        }
        for index in range(32)
    )
    for index in range(16):
        history_rows.append(
            {
                "entry_type": "action",
                "step": index,
                "kind": "tool",
                "content": json.dumps(
                    {
                        "kind": "tool",
                        "tool_id": "fixture.read",
                        "arguments": {"index": index},
                    },
                    separators=(",", ":"),
                ),
            }
        )
        history_rows.append(
            {
                "entry_type": "observation",
                "step": index,
                "kind": "fixture_result",
                "status": "ok",
                "error_code": "",
                "summary": f"result-{index}",
                "target": "https://target.test",
            }
        )
    for count in range(1, len(history_rows) + 1):
        call(
            ModelVisibleContext(
                run_id="run-action-cache-history",
                step=count,
                objective="Keep an append-only action history.",
                task_type="web",
                history=tuple(history_rows[:count]),
                evidence_pointers=evidence_pointers,
            ),
            capabilities,
        )

    prompts = [
        json.dumps(
            {
                "tools": call_row.get("tools"),
                "messages": call_row["messages"],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for call_row in calls
    ]
    encoding = tiktoken.get_encoding("cl100k_base")
    cached_tokens = 0
    total_tokens = 0
    for index, current in enumerate(prompts):
        total_tokens += len(encoding.encode(current))
        if index == 0:
            continue
        previous = prompts[index - 1]
        common = 0
        for left, right in zip(previous, current):
            if left != right:
                break
            common += 1
        cached_tokens += len(encoding.encode(current[:common]))
    assert cached_tokens / total_tokens >= 0.9

    for row in calls:
        messages = row["messages"]
        assert isinstance(messages, list)
        for message in messages:
            if message["role"] != "assistant":
                continue
            assert message["content"] == ""
            calls_payload = message["tool_calls"]
            assert len(calls_payload) == 1
            function = calls_payload[0]["function"]
            assert function["name"].startswith("cap__fixture_read_")
            arguments = _parse_json_object(function["arguments"])
            assert isinstance(arguments["index"], int)

    last_messages = calls[-1]["messages"]
    assert isinstance(last_messages, list)
    current_state = _parse_json_object(
        last_messages[-1]["content"].removeprefix("Current state: ")
    )
    assert current_state["evidence_pointer_count"] == 32
    assert len(current_state["evidence_pointers"]) == 2


def test_model_call_keeps_prior_state_messages_inside_cached_prefix() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return _native_tool_result("finish", {"message": "done"})

    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("general",),
            description="Read a bounded fixture source file.",
            input_schema={"index": {"type": "integer", "required": True}},
        ),
    )
    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    history_rows: list[dict[str, object]] = []
    for step in range(8):
        if step >= 2:
            index = step - 2
            history_rows.extend(
                (
                    {
                        "entry_type": "action",
                        "step": index,
                        "action": {
                            "kind": "tool",
                            "tool_id": "fixture.read",
                            "arguments": {"index": index},
                        },
                    },
                    {
                        "entry_type": "observation",
                        "step": index,
                        "kind": "fixture_result",
                        "status": "ok",
                        "summary": f"result-{index}",
                        "target": "http://target.test",
                    },
                )
            )
        call(
            ModelVisibleContext(
                run_id="run-state-prefix",
                step=step,
                remaining_steps=20 - step,
                objective="Keep the provider prefix append-only.",
                target="http://target.test",
                task_type="web",
                history=tuple(history_rows),
                evidence_pointers=(
                    {
                        "kind": "http_response",
                        "target": f"http://target.test/{step}",
                        "summary": f"HTTP {200 + (step % 2)}",
                        "artifact_available": True,
                        "artifact_ref": f"artifact-{step}",
                    },
                ),
                memory_records=(
                    {
                        "kind": "http_response",
                        "target": "http://target.test",
                        "summary": f"memory-{step}",
                        "created_at": "2026-01-01T00:00:00+00:00",
                    },
                ),
            ),
            capabilities,
        )

    for index in range(2, len(calls)):
        previous = calls[index - 1]["messages"]
        current = calls[index]["messages"]
        assert isinstance(previous, list)
        assert isinstance(current, list)
        assert current[: len(previous)] == previous
        assert calls[index - 1]["tools"] == calls[index]["tools"]

    last_state = _parse_json_object(
        calls[-1]["messages"][-1]["content"].removeprefix("Current state: ")
    )
    assert last_state["remaining_steps"] == 13
    recent_calls = last_state["recent_tool_calls"]
    assert len(recent_calls) == 6
    assert all(item.startswith("fixture.read ") for item in recent_calls)
    assert [json.loads(item.split(" ", 1)[1])["index"] for item in recent_calls] == [
        0,
        1,
        2,
        3,
        4,
        5,
    ]


def test_model_call_projects_semantic_evidence_and_memory_without_platform_ids() -> (
    None
):
    calls: list[list[dict[str, str]]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            calls.append(messages)
            return _native_tool_result("finish", {"message": "done"})

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    call(
        ModelVisibleContext(
            run_id="run-visible-projection",
            step=2,
            objective="Inspect evidence.",
            evidence_pointers=(
                {
                    "kind": "http_response",
                    "target": "https://target.test",
                    "summary": "200 response body",
                    "artifact_available": True,
                    "artifact_sha256": "abc123",
                },
            ),
            memory_records=(
                {
                    "kind": "tool",
                    "target": "https://target.test",
                    "summary": "prior evidence-backed result",
                    "created_at": "2026-01-01T00:00:00+00:00",
                },
            ),
        ),
        (),
    )

    prompt = calls[0][-1]["content"]
    assert "200 response body" in prompt
    assert "prior evidence-backed result" in prompt
    assert "evidence_id" not in prompt
    assert "observation_id" not in prompt
    assert "artifact_id" not in prompt
    assert "memory_id" not in prompt


def test_runtime_manager_reopens_a_protocol_failed_checkpoint(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
    )
    task = TaskSpec(
        task_id="task-resume",
        objective="Continue after a parser repair.",
        task_type="general",
        metadata={"max_steps": 96},
    )
    store.create_run("run-resume", task)
    store.append_event("run-resume", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-resume",
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "model_protocol_failed"},
    )
    starts: list[tuple[str, int]] = []
    monkeypatch.setattr(
        manager,
        "start",
        lambda request, *, run_id, bundle_factory=None: (
            starts.append((run_id, request.max_steps)) or run_id
        ),
    )

    summary = manager.resume("run-resume", reason="JSON repair deployed")

    assert summary.status == RunStatus.RUNNING
    assert starts == [("run-resume", 96)]
    assert store.events("run-resume")[-1].event_type == RunEventType.RUN_RESUMED


def test_runtime_manager_requires_an_explicit_budget_extension(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
    )
    task = TaskSpec(
        task_id="task-budget",
        objective="Continue after an exhausted budget.",
        task_type="general",
        metadata={"max_steps": 40},
    )
    store.create_run("run-budget", task)
    store.append_event("run-budget", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-budget",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )
    starts: list[tuple[str, int]] = []
    monkeypatch.setattr(
        manager,
        "start",
        lambda request, *, run_id, bundle_factory=None: (
            starts.append((run_id, request.max_steps)) or run_id
        ),
    )

    with pytest.raises(ValueError, match="explicit higher budget ceiling"):
        manager.resume("run-budget")

    summary = manager.resume(
        "run-budget",
        reason="operator-approved continuation",
        max_steps=64,
    )

    assert summary.status == RunStatus.RUNNING
    assert starts == [("run-budget", 64)]
    assert store.task("run-budget").metadata["max_steps_revised_from"] == 40


def test_runtime_manager_extends_operator_budget_and_resumes_same_run(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
    )
    manifest = {
        "schema_version": "netsec.runtime_v3_execution_budget/1",
        "run_id": "run-budget-extension",
        "root_instance_id": "run-budget-extension-root",
        "root_role": "main_agent",
        "run_limits": {
            "max_uncached_tokens": 1_000_000,
            "max_cost_usd": 0.12,
            "max_tool_calls": 256,
        },
        "agent_limits_by_role": {
            "main_agent": {
                "max_total_tokens": 6_000_000,
                "max_cost_usd": 0.2,
                "max_tool_calls": 500,
            }
        },
    }
    task = TaskSpec(
        task_id="task-budget-extension",
        objective="Continue the same task after a budget top-up.",
        task_type="general",
        metadata={
            "max_steps": 40,
            "execution_budget": manifest,
            "run_budget_policy": {
                "max_cost_usd": 0.12,
                "max_uncached_tokens": 1_000_000,
                "max_tool_calls": 256,
            },
        },
    )
    store.create_run("run-budget-extension", task)
    store.append_event("run-budget-extension", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-budget-extension",
        RunEventType.MODEL_DECISION,
        {
            "agent_instance_id": "run-budget-extension-root",
            "kind": "continue",
            "usage": {
                "prompt_tokens": 700_000,
                "cached_prompt_tokens": 100_000,
                "uncached_prompt_tokens": 600_000,
                "completion_tokens": 100_000,
                "estimated_cost_usd": 0.08,
            },
        },
    )
    store.append_event(
        "run-budget-extension",
        RunEventType.TOOL_STARTED,
        {
            "agent_instance_id": "run-budget-extension-root",
            "call_id": "call-before-top-up",
            "capability_id": "exec.process.run",
        },
    )
    store.append_event(
        "run-budget-extension",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )
    started: list[str] = []
    monkeypatch.setattr(
        manager,
        "start",
        lambda request, *, run_id, bundle_factory=None: (
            started.append(run_id) or run_id
        ),
    )

    with pytest.raises(ValueError, match="explicit higher budget ceiling"):
        manager.resume("run-budget-extension")
    with pytest.raises(ValueError, match="max_cost_usd must increase"):
        manager.resume("run-budget-extension", max_cost_usd=0.12)

    summary = manager.resume(
        "run-budget-extension",
        reason="operator approved top-up",
        max_cost_usd=0.3,
        max_uncached_tokens=2_500_000,
        max_tool_calls=600,
        max_total_tokens=8_000_000,
    )

    assert summary.status == RunStatus.RUNNING
    assert started == ["run-budget-extension"]
    updated = store.task("run-budget-extension")
    updated_manifest = updated.metadata["execution_budget"]
    assert updated_manifest["run_limits"] == {
        "max_uncached_tokens": 2_500_000,
        "max_cost_usd": 0.3,
        "max_tool_calls": 600,
        "max_total_tokens": 8_000_000,
    }
    root_limits = updated_manifest["agent_limits_by_role"]["main_agent"]
    assert root_limits == {
        "max_total_tokens": 8_000_000,
        "max_cost_usd": 0.3,
        "max_tool_calls": 600,
    }
    assert updated.metadata["run_budget_policy"] == {
        "max_cost_usd": 0.3,
        "max_uncached_tokens": 2_500_000,
        "max_tool_calls": 600,
        "max_total_tokens": 8_000_000,
    }
    extension = store.events("run-budget-extension")[-1].payload["budget_extension"]
    assert extension["previous"]["max_cost_usd"] == 0.12
    assert extension["effective"]["max_cost_usd"] == 0.3
    assert updated.metadata["max_steps"] == 40
    from netsec_control_plane.runtime_v3_budget_policy import (
        build_execution_budget_ledger,
    )

    ledger = build_execution_budget_ledger(
        updated_manifest,
        event_reader=store.events,
    )
    assert ledger is not None
    assert ledger.run_limits.max_cost_usd == 0.3
    assert ledger.run_limits.max_uncached_tokens == 2_500_000
    assert ledger.run_limits.max_tool_calls == 600
    assert ledger.remaining("run-budget-extension-root") == {
        "cost_usd": 0.22,
        "total_tokens": 7_200_000,
        "uncached_tokens": 1_800_000,
    }
    usage = ledger.usage("run-budget-extension-root")
    assert usage["estimated_cost_usd"] == 0.08
    assert usage["total_tokens"] == 800_000
    assert usage["uncached_tokens"] == 700_000
    assert usage["tool_calls"] == 1


def test_budget_resume_reprovisions_verified_ephemeral_target_same_run(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    old_target = "http://172.30.0.5:8080"
    new_target = "http://172.30.0.9:8080"
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-isolated-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/sandbox:test",
                "network_mode": "netsec-v3-net-budget-resume",
            }
        },
    )

    def target_handle(target: str, generation: int) -> dict[str, object]:
        return {
            "schema_version": "netsec.runtime_v3_target_handle/1",
            "lifecycle": "ephemeral",
            "owner": "platform",
            "engine": "docker",
            "runtime": "docker",
            "run_id": "run-budget-resume-target",
            "adapter_id": "",
            "container_name": "netsec-v3-target-budget-resume",
            "container_id": f"container-{generation}",
            "network_name": "netsec-v3-net-budget-resume",
            "target": target,
            "generation": generation,
        }

    manifest = {
        "run_limits": {"max_cost_usd": 0.12},
        "root_role": "main_agent",
        "agent_limits_by_role": {"main_agent": {"max_cost_usd": 0.12}},
    }
    task = TaskSpec(
        task_id="task-budget-resume-target",
        objective="Resume a budget-exhausted disposable target Run.",
        task_type="general",
        target=old_target,
        environment_id=environment.environment_id,
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        metadata={
            "environment": environment.model_dump(mode="json"),
            "scope_targets": [old_target],
            "target_lifecycle_handle": target_handle(old_target, 1),
            "max_steps": 40,
            "execution_budget": manifest,
            "run_budget_policy": {"max_cost_usd": 0.12},
        },
    )
    store.create_run("run-budget-resume-target", task)
    store.append_event("run-budget-resume-target", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-budget-resume-target",
        RunEventType.TARGET_PROVISIONED,
        {"handle": target_handle(old_target, 1)},
    )
    store.append_event(
        "run-budget-resume-target",
        RunEventType.TARGET_DISPOSED,
        {
            "generation": 1,
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
        },
    )
    store.append_event(
        "run-budget-resume-target",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    class ReprovisioningTargets:
        def __init__(self) -> None:
            self.allow_values: list[bool] = []
            self.minimum_generations: list[int] = []

        def materialize(
            self,
            *,
            run_id: str,
            task: TaskSpec,
            environment: ExecutionEnvironmentSpec,
            allow_reprovision: bool = False,
            minimum_generation: int = 0,
        ) -> TargetMaterialization:
            self.allow_values.append(allow_reprovision)
            self.minimum_generations.append(minimum_generation)
            handle = target_handle(new_target, 2)
            updated = task.model_copy(
                update={
                    "target": new_target,
                    "metadata": {
                        **task.metadata,
                        "scope_targets": [new_target],
                        "target_lifecycle_handle": handle,
                    },
                }
            )
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=handle,
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task: TaskSpec) -> dict[str, object]:
            del run_id, task
            return {
                "generation": 2,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
            }

    targets = ReprovisioningTargets()
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
        ephemeral_target_manager=targets,
    )
    started: list[str] = []
    monkeypatch.setattr(
        manager,
        "start",
        lambda request, *, run_id, bundle_factory=None: (
            started.append(run_id) or run_id
        ),
    )

    summary = manager.resume(
        "run-budget-resume-target",
        reason="operator top-up with fresh isolated target",
        max_cost_usd=0.24,
    )

    assert summary.status == RunStatus.RUNNING
    assert started == ["run-budget-resume-target"]
    assert targets.allow_values == [True]
    assert targets.minimum_generations == [1]
    rebound = store.task("run-budget-resume-target")
    assert rebound.target == new_target
    assert rebound.metadata["scope_targets"] == [new_target]
    assert rebound.metadata["target_lifecycle_handle"]["generation"] == 2
    events = store.events("run-budget-resume-target")
    provisioned = [
        item for item in events if item.event_type is RunEventType.TARGET_PROVISIONED
    ]
    assert [item.payload["handle"]["generation"] for item in provisioned[-1:]] == [2]
    assert [item.sequence for item in events] == list(range(1, len(events) + 1))


def test_ephemeral_budget_resume_failure_does_not_reopen_terminal_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-isolated-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/sandbox:test",
                "network_mode": "netsec-v3-net-budget-fail",
            }
        },
    )
    task = TaskSpec(
        task_id="task-ephemeral-resume-fail",
        objective="Keep the terminal truth when target recovery fails.",
        task_type="general",
        target="http://172.30.0.8:8080",
        environment_id=environment.environment_id,
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        metadata={
            "environment": environment.model_dump(mode="json"),
            "target_lifecycle_handle": {
                "lifecycle": "ephemeral",
                "owner": "platform",
                "target": "http://172.30.0.8:8080",
                "generation": 1,
                "container_name": "netsec-v3-target-fail",
                "network_name": "netsec-v3-net-fail",
            },
            "execution_budget": {
                "run_limits": {"max_cost_usd": 0.12},
                "root_role": "main_agent",
                "agent_limits_by_role": {
                    "main_agent": {"max_cost_usd": 0.12}
                },
            },
            "run_budget_policy": {"max_cost_usd": 0.12},
        },
    )
    store.create_run("run-ephemeral-resume-fail", task)
    store.append_event("run-ephemeral-resume-fail", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-ephemeral-resume-fail",
        RunEventType.TARGET_DISPOSED,
        {"generation": 1, "cleanup_verified": True},
    )
    store.append_event(
        "run-ephemeral-resume-fail",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "budget_exhausted"},
    )

    class UnavailableTargets:
        def materialize(self, *, run_id: str, task: TaskSpec, environment, **kwargs):
            del run_id, task, environment, kwargs
            raise RuntimeError("isolated target runtime is unavailable")

        def dispose(self, *, run_id: str, task: TaskSpec):
            del run_id, task
            return None

    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
        ephemeral_target_manager=UnavailableTargets(),
    )

    with pytest.raises(ValueError, match="ephemeral target lifecycle failed"):
        manager.resume("run-ephemeral-resume-fail", max_cost_usd=0.24)

    row = store.run_row("run-ephemeral-resume-fail")
    assert row["status"] == RunStatus.PARTIAL.value
    assert row["terminal_reason"] == "budget_exhausted"
    events = store.events("run-ephemeral-resume-fail")
    assert events[-1].event_type is RunEventType.RUN_FINISHED
    unchanged = store.task("run-ephemeral-resume-fail")
    assert "budget_extensions" not in unchanged.metadata
    assert unchanged.metadata["run_budget_policy"]["max_cost_usd"] == 0.12


def test_runtime_manager_preflights_resume_before_reopening_terminal_state(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
    )
    task = TaskSpec(
        task_id="task-invalid-adapter",
        objective="Resume a task whose adapter is no longer registered.",
        task_type="benchmark",
        adapter_id="missing.adapter",
        metadata={"max_steps": 32},
    )
    store.create_run("run-invalid-adapter", task)
    store.append_event("run-invalid-adapter", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-invalid-adapter",
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "provider_failed"},
    )

    with pytest.raises(ValueError, match="adapter is not registered"):
        manager.resume("run-invalid-adapter", reason="retry")

    assert store.run_row("run-invalid-adapter")["terminal_reason"] == "provider_failed"
    assert (
        store.events("run-invalid-adapter")[-1].event_type == RunEventType.RUN_FINISHED
    )


def test_runtime_manager_can_adopt_an_orphaned_resumed_run(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: SimpleNamespace(configured=True),
        secret_provider=lambda: {},
    )
    task = TaskSpec(
        task_id="task-orphan",
        objective="Adopt an interrupted resumed run.",
        task_type="general",
        metadata={"max_steps": 32},
    )
    store.create_run("run-orphan", task)
    store.append_event("run-orphan", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-orphan",
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "provider_failed"},
    )
    store.append_event(
        "run-orphan",
        RunEventType.RUN_RESUMED,
        {
            "previous_terminal_reason": "provider_failed",
            "resume_reason": "interrupted before thread start",
            "max_steps": 32,
            "revised_from_max_steps": 32,
        },
        actor="operator",
        idempotency_key="orphan-resume",
    )
    starts: list[tuple[str, int]] = []
    monkeypatch.setattr(
        manager,
        "start",
        lambda request, *, run_id, bundle_factory=None: (
            starts.append((run_id, request.max_steps)) or run_id
        ),
    )

    summary = manager.resume("run-orphan", reason="adopt orphan")

    assert summary.status == RunStatus.RUNNING
    assert starts == [("run-orphan", 32)]
    assert [event.event_type for event in store.events("run-orphan")].count(
        RunEventType.RUN_RESUMED
    ) == 1


def test_resume_uses_the_model_binding_frozen_at_run_creation(
    tmp_path: Path,
) -> None:
    planner = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    judge = SimpleNamespace(
        configured=True,
        provider="provider-judge",
        model="model-judge",
        base_url="https://provider-judge.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_JUDGE_KEY",
        backend="openai",
    )
    statuses = {"main_agent": planner, "evidence_judge": judge}
    observed: list[object] = []
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda role: statuses[role],
        secret_provider=lambda: {},
        provider_factory=lambda status: observed.append(status) or SimpleNamespace(),
    )
    request = RuntimeV3RunRequest(
        objective="Freeze the model binding.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )
    task = manager._task_for("run-frozen-model", request)
    frozen = dict(task.metadata["model_bindings"]["planner"])

    planner.provider = "provider-b"
    planner.model = "model-b"
    planner.base_url = "https://provider-b.test/v1"
    judge.provider = "provider-judge-b"
    judge.model = "model-judge-b"
    bundle = manager._production_bundle(task, request)

    assert frozen["provider"] == "provider-a"
    assert frozen["model"] == "model-a"
    assert observed == [
        frozen,
        {
            **task.metadata["model_bindings"]["judge"],
        },
        {
            **task.metadata["model_bindings"]["objective_verifier"],
        },
    ]
    assert [item["role"] for item in observed] == [
        "planner",
        "judge",
        "objective_verifier",
    ]
    assert observed[1]["provider"] == "provider-judge"
    assert observed[2]["model"] == "model-judge"
    assert bundle.model.last_usage == {}
    manager.store.close()


def test_product_runtime_honors_the_run_environment_and_persists_it(
    tmp_path: Path,
) -> None:
    status = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="competition-sandbox",
        kind=ExecutionEnvironmentKind.PLATFORM_SANDBOX,
        supports_persistent_workspace=True,
        limits={"available_providers": ["platform_api"]},
    )
    request = RuntimeV3RunRequest(
        objective="Run in the supplied sandbox.",
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
        environment=environment,
    )
    task = manager._task_for("run-environment", request)
    manager.store.create_run("run-environment", task)

    bundle = manager._production_bundle(task, request)
    resumed_request = manager._request_from_stored_task("run-environment")

    assert task.environment_id == "competition-sandbox"
    assert (
        bundle.tools.runtime.environment.kind
        == ExecutionEnvironmentKind.PLATFORM_SANDBOX
    )
    assert bundle.tools.runtime.environment.environment_id == "competition-sandbox"
    assert resumed_request.environment == environment.model_copy(
        update={"workspace": str((tmp_path / "workspace").resolve())}
    )
    manager.store.close()


def test_environment_profile_is_an_allow_list_not_the_active_pack_set(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Inspect the authorized web target.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
        environment=ExecutionEnvironmentSpec(
            environment_id="limited-web",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            limits={"allowed_packs": ["web-api", "exec-whitebox"]},
        ),
    )

    task = manager._task_for("run-allow-list", request)

    assert task.capability_packs == ("web-api", "exec-whitebox")

    disallowed = request.model_copy(update={"capability_packs": ("crypto",)})
    with pytest.raises(ValueError, match="not allowed"):
        manager._task_for("run-disallowed-pack", disallowed)
    manager.store.close()


def test_resource_scope_targets_survive_product_task_compilation(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Audit an authorized cloud account.",
        task_type="cloud",
        resource_scope_targets=("aws:account:123456789012",),
        capability_packs=("cloud",),
    )

    task = manager._task_for("run-resource-scope", request)

    assert task.resource_scope_targets == ("aws:account:123456789012",)
    assert task.metadata["resource_scope_targets"] == [
        "aws:account:123456789012"
    ]
    manager.store.close()


def test_product_catalog_derives_options_from_registered_runtime_data(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        package_directory=tmp_path / "packages",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    catalog = manager.catalog()

    assert "cloud" in catalog.task_types
    assert "repair" in catalog.task_types
    assert len(catalog.roles) == 19
    assert any(item.role == "web_security_analyst" for item in catalog.roles)
    assert all(item.delegation_enabled for item in catalog.roles)
    assert any(item.pack_id == "cloud" for item in catalog.capability_packs)
    assert any(
        item.profile_id == "competition-isolated"
        and item.network_policy == "isolated_container"
        for item in catalog.environments
    )
    assert any(item.pack_id == "pwn-interactive" for item in catalog.capability_packs)
    assert {
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
        "crypto-rsa",
        "cloud-iac",
        "repair-projectgraph",
        "host-ad-ldif",
        "supply-chain",
        "container-config",
        "mobile-apk",
        "forensics-disk",
        "api-contract",
        "forensics-browser",
        "host-baseline",
        "pwn-core",
        "recon-results",
        "vuln-reports",
        "forensics-artifacts",
        "repair-evidence",
        "recon-intel",
        "recon-active",
        "osint-registry",
        "api-transports",
        "crypto-analysis",
        "crypto-solvers",
        "host-ad-protocols",
    } <= {item.pack_id for item in catalog.capability_packs}
    preflight = {
        item.capability_id: item for item in manager.capability_preflight()
    }
    for capability_id, module_name in (
        ("crypto.z3.solve", "z3"),
        ("crypto.sage.factor", "sage"),
        ("api.websocket.receive", "websockets"),
        ("api.grpc.health", "grpc"),
        ("ad.ldap.query", "ldap3"),
        ("web.browser.inspect", "playwright"),
        ("web.session.login", "playwright"),
    ):
        try:
            installed = importlib.util.find_spec(module_name) is not None
        except (ImportError, ModuleNotFoundError, ValueError):
            installed = False
        expected = "available" if installed else "unavailable"
        assert preflight[capability_id].status == expected, capability_id
    assert {item.profile_id for item in catalog.environments} >= {
        "kali-full",
        "container-portable",
        "competition-sandbox",
    }
    assert catalog.default_environment_profile == "kali-full"
    assert catalog.task_package_enabled is True
    manager.store.close()


def test_environment_profile_request_is_resolved_server_side(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Run a portable cryptography task.",
        task_type="cryptography",
        environment_profile="competition-sandbox",
        capability_packs=("crypto",),
    )

    task = manager._task_for("run-profile-request", request)

    environment = task.metadata["environment"]
    assert environment["kind"] == "platform_sandbox"
    assert environment["network_policy"] == "platform_policy"
    assert task.metadata["environment_profile"] == "competition-sandbox"
    with pytest.raises(ValueError, match="either environment"):
        manager._task_for(
            "run-profile-conflict",
            request.model_copy(
                update={
                    "environment": ExecutionEnvironmentSpec(
                        environment_id="explicit",
                        kind=ExecutionEnvironmentKind.LOCAL_VM,
                    )
                }
            ),
        )
    manager.store.close()


def test_resume_uses_frozen_environment_when_profile_is_recorded(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Resume with the frozen environment.",
        target="https://target.test",
        task_type="web",
        environment_profile="kali-full",
        capability_packs=("web-api",),
    )
    task = manager._task_for("run-profile-resume", request)
    frozen_environment = ExecutionEnvironmentSpec.model_validate(
        task.metadata["environment"]
    )
    store.create_run("run-profile-resume", task)
    store.append_event("run-profile-resume", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-profile-resume",
        RunEventType.RUN_PAUSED,
        {"reason": "awaiting_user"},
    )
    started: list[RuntimeV3RunRequest] = []

    def fake_start(resume_request, *, run_id, bundle_factory=None):
        assert run_id == "run-profile-resume"
        assert bundle_factory is None
        started.append(resume_request)
        return run_id

    monkeypatch.setattr(manager, "start", fake_start)

    summary = manager.resume("run-profile-resume", reason="continue live run")

    assert summary.status == RunStatus.RUNNING
    assert len(started) == 1
    assert started[0].environment == frozen_environment
    assert started[0].environment_profile == "kali-full"
    persisted = store.task("run-profile-resume")
    assert ExecutionEnvironmentSpec.model_validate(
        persisted.metadata["environment"]
    ) == frozen_environment
    assert persisted.metadata["environment_profile"] == "kali-full"
    store.close()


def test_stored_run_request_preserves_explicit_agent_role_for_recovery(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Preserve the explicit role contract across recovery.",
        task_type="web",
        agent_role="web_security_analyst",
        agent_profile_id="runtime-v3-web-agent",
        capability_packs=("web-api",),
    )
    task = manager._task_for("run-explicit-role-recovery", request)
    manager.store.create_run("run-explicit-role-recovery", task)

    recovered = manager._request_from_stored_task("run-explicit-role-recovery")

    assert recovered.agent_role == "web_security_analyst"
    assert recovered.agent_profile_id == "runtime-v3-web-agent"
    assert recovered.capability_packs == ("web-api",)
    manager.store.close()


def test_existing_run_reuses_frozen_task_after_registry_change(tmp_path: Path) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Preserve the frozen Agent profile across resume.",
        task_type="web",
        preset_id="assessment",
        target_context="live",
        continuity_mode="sustained",
    )
    original = manager._task_for("run-frozen-task", request)
    manager.store.create_run("run-frozen-task", original)

    class ExplodingHarness:
        def apply_task(self, *args, **kwargs):
            raise AssertionError("stored runs must not be recomposed")

    manager.harness_registry = ExplodingHarness()
    recovered = manager._task_for(
        "run-frozen-task",
        manager._request_from_stored_task("run-frozen-task"),
    )

    assert recovered == original
    assert recovered.agent_profile is not None
    assert recovered.agent_profile.profile_hash == original.agent_profile.profile_hash
    assert recovered.agent_instance_id == "run-frozen-task-root"
    with pytest.raises(RunIdentityConflict, match="preset_id"):
        manager._task_for(
            "run-frozen-task",
            request.model_copy(update={"preset_id": "ctf"}),
        )
    with pytest.raises(RunIdentityConflict, match="scope_targets"):
        manager._task_for(
            "run-frozen-task",
            request.model_copy(update={"scope_targets": ("https://example.test",)}),
        )
    manager.store.close()


def test_run_summary_projects_role_environment_and_scope_provenance(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Audit an authorized cloud account.",
        task_type="cloud",
        scope_targets=("https://example.test",),
        resource_scope_targets=("aws:account:123456789012",),
        capability_packs=("cloud", "osint-corroboration"),
        environment_profile="kali-full",
    )
    task = manager._task_for("run-summary-provenance", request)
    manager.store.create_run("run-summary-provenance", task)

    summary = RuntimeV3ViewModelProjector().project(
        "run-summary-provenance",
        manager.store,
    ).summary

    assert summary.agent_role == "cloud_security_analyst"
    assert summary.agent_profile_id == "runtime-v3-cloud-agent"
    assert summary.preset_id == "general"
    assert summary.target_context == "lab"
    assert summary.continuity_mode == "single_run"
    assert summary.capability_packs == ("cloud", "osint-corroboration")
    assert summary.resource_scope_targets == ("aws:account:123456789012",)
    assert "https://example.test" in summary.scope_targets
    assert summary.environment_id == "runtime-v3-local-vm"
    assert summary.environment_kind == "local_vm"
    manager.store.close()


def test_product_context_binds_the_declarative_role_catalog(tmp_path: Path) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    builder = manager._effective_context_builder()
    task = manager._task_for(
        "run-role-catalog",
        RuntimeV3RunRequest(
            objective="Choose an appropriate specialist when useful.",
            task_type="pentesting",
            capability_packs=("host-ad",),
        ),
    )

    assert len(builder.role_catalog) == 19
    assert task.agent_profile is not None
    assert task.agent_profile.delegation_policy.enabled is True
    assert ActionKind.DELEGATE in task.allowed_actions
    manager.store.close()


def test_product_runtime_builds_remote_shell_from_environment_limits() -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="remote-kali",
        kind=ExecutionEnvironmentKind.HYBRID,
        limits={
            "remote_shell": {
                "host": "10.134.86.80",
                "user": "kali",
                "port": 22,
                "known_hosts_file": "/workspace/known_hosts",
                "identity_file": "/workspace/id_ed25519",
            }
        },
    )

    runner = create_process_runner(environment)

    assert runner is not None
    assert runner.host == "10.134.86.80"
    assert runner.user == "kali"
    assert runner.known_hosts_file == "/workspace/known_hosts"


def test_ephemeral_adapter_run_uses_platform_target_events_and_disposal(
    tmp_path: Path,
) -> None:
    class LifecycleDouble:
        def __init__(self) -> None:
            self.disposed: list[str] = []

        def materialize(self, *, run_id: str, task: TaskSpec, environment):
            existing_handle = task.metadata.get("target_lifecycle_handle")
            if isinstance(existing_handle, dict):
                return TargetMaterialization(
                    task=task,
                    environment=environment,
                    handle=existing_handle,
                    provisioned=False,
                )
            target = "http://172.30.0.5:8080"
            updated = task.model_copy(
                update={
                    "target": target,
                    "target_lifecycle": TargetLifecycleMode.EPHEMERAL,
                    "metadata": {
                        **task.metadata,
                        "scope_targets": [target],
                        "target_lifecycle_handle": {
                            "schema_version": "netsec.runtime_v3_target_handle/1",
                            "lifecycle": "ephemeral",
                            "owner": "platform",
                            "run_id": run_id,
                            "container_name": "netsec-v3-target-test",
                            "network_name": "netsec-v3-net-test",
                            "target": target,
                        },
                    },
                }
            )
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=updated.metadata["target_lifecycle_handle"],
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task: TaskSpec | None):
            del task
            self.disposed.append(run_id)
            return {
                "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
                "errors": [],
            }

    class AcceptingEvaluator:
        def submit(self, task, action, observations):
            del task, action, observations
            return EvaluatorFeedback(status="accepted", message="accepted")

    registry = AdapterRegistry()
    registry.register(
        TaskAdapterSpec(
            adapter_id="fixture-ephemeral-adapter",
            task_type="ctf",
            objective="Solve a disposable challenge target.",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            managed_target=ManagedTargetSpec(
                image="netsec/challenge:test",
                container_port=8080,
            ),
            environment_id="runtime-v3-isolated-container",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-fixture-ephemeral",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            evaluator=EvaluatorContract(
                evaluator_id="fixture-ephemeral-oracle",
                submission=SubmissionContract(
                    url="https://oracle.test/submit",
                    body_template={"flag": "{{solution}}"},
                ),
                response=EvaluatorResponseContract(),
                scope_targets=("https://oracle.test",),
            ),
            termination=TerminationContract(mode="evaluator"),
        )
    )
    lifecycle = LifecycleDouble()
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=registry,
        ephemeral_target_manager=lifecycle,
    )
    request = RuntimeV3RunRequest(
        objective="Solve the isolated challenge.",
        target="",
        task_type="ctf",
        scope_targets=(),
        adapter_id="fixture-ephemeral-adapter",
    )
    with pytest.raises(ValueError, match="provisioned by the platform"):
        manager._task_for(
            "run-ephemeral-caller-target",
            request.model_copy(update={"target": "http://attacker.invalid"}),
        )
    with pytest.raises(ValueError, match="environment_id"):
        manager._task_for(
            "run-ephemeral-host-environment",
            request.model_copy(update={"environment_profile": "kali-full"}),
        )

    model = QueueModel()
    model.actions = [
        AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
        AgentAction(
            kind=ActionKind.OBSERVATION,
            observation="fixture returned a stable marker",
            evidence_refs=("evidence-fixture",),
        ),
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="flag{fixture}",
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="submitted"),
    ]

    def bundle_factory(task, run):
        del task, run
        return replace(_bundle(model), evaluator=AcceptingEvaluator())

    outcome = manager.run_sync(
        request,
        run_id="run-ephemeral-adapter",
        bundle_factory=bundle_factory,
    )

    assert outcome.status == RunStatus.SUCCEEDED
    stored = manager.store.task("run-ephemeral-adapter")
    assert stored.target == "http://172.30.0.5:8080"
    assert stored.target_lifecycle is TargetLifecycleMode.EPHEMERAL
    assert stored.metadata["target_lifecycle_handle"]["owner"] == "platform"
    events = manager.store.events("run-ephemeral-adapter")
    event_types = [item.event_type for item in events]
    provisioned = [item for item in events if item.event_type == RunEventType.TARGET_PROVISIONED]
    disposed = [item for item in events if item.event_type == RunEventType.TARGET_DISPOSED]
    assert len(provisioned) == 1
    assert len(disposed) == 1
    assert disposed[0].payload["cleanup_verified"] is True
    assert event_types.index(RunEventType.TARGET_DISPOSED) < event_types.index(
        RunEventType.RUN_FINISHED
    )
    assert lifecycle.disposed == ["run-ephemeral-adapter"]
    manager.store.close()


def test_product_runtime_uses_current_container_boundary_for_portable_mode(
    tmp_path: Path,
) -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="portable-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="container_policy",
        limits={
            "container": {
                "mode": "current",
                "timeout_seconds": 45,
            }
        },
    )

    runner = create_process_runner(
        environment,
        workspace=tmp_path,
    )

    assert isinstance(runner, LocalProcessRunner)
    assert runner.timeout_seconds == 45
    assert (
        process_provider_kind(environment)
        == CapabilityProviderKind.CONTAINER_PROCESS
    )


def test_product_runtime_builds_isolated_container_runner_for_docker_mode(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "netsec_execution_service.adapters.shutil.which",
        lambda _engine: "/usr/bin/docker",
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    environment = ExecutionEnvironmentSpec(
        environment_id="docker-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="container_policy",
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/portable:test",
                "network_mode": "none",
                "workspace_mount": "/workspace",
                "env_allowlist": ["SAFE_VALUE"],
            }
        },
    )

    runner = create_process_runner(
        environment,
        workspace=workspace,
    )

    assert isinstance(runner, ContainerProcessRunner)
    assert runner.workspace == workspace.resolve()
    assert runner.image == "netsec/portable:test"
    assert runner.network_mode == "none"
    assert runner.env_allowlist == frozenset({"SAFE_VALUE"})


def test_ephemeral_target_requires_real_isolated_process_runner(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    environment = ExecutionEnvironmentSpec(
        environment_id="runtime-v3-isolated-container",
        kind=ExecutionEnvironmentKind.CONTAINER,
        network_policy="isolated_container",
        filesystem_policy="container_workspace",
        limits={
            "container": {
                "mode": "docker",
                "engine": "docker",
                "image": "netsec/sandbox:test",
                "network_mode": "none",
            }
        },
    )
    runner = ContainerProcessRunner(
        engine="docker",
        image="netsec/sandbox:test",
        workspace=workspace,
        network_mode="none",
    )

    assert ephemeral_execution_boundary_reason(environment, runner) == ""
    non_isolated = environment.model_copy(
        update={
            "kind": ExecutionEnvironmentKind.LOCAL_VM,
            "network_policy": "operator_trusted",
        }
    )
    assert "container execution environment" in ephemeral_execution_boundary_reason(
        non_isolated,
        runner,
    )
    assert "live container process runner" in ephemeral_execution_boundary_reason(
        environment,
        None,
    )
    env_leaking_runner = ContainerProcessRunner(
        engine="docker",
        image="netsec/sandbox:test",
        workspace=workspace,
        network_mode="none",
        env_allowlist=("DEEPSEEK_API_KEY",),
    )
    assert "environment allowlist" in ephemeral_execution_boundary_reason(
        environment,
        env_leaking_runner,
    )


def test_product_runtime_exposes_optional_playwright_browser_driver() -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="browser-enabled",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_browser=True,
        limits={"browser_timeout_ms": 12000},
    )

    driver = create_browser_driver(environment)

    assert driver is not None
    assert driver.timeout_ms == 12000


def test_product_browser_driver_applies_scope_to_requests_and_subresources() -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="browser-scoped",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_browser=True,
        limits={"browser_timeout_ms": 12000},
    )
    policy = PolicyEngine(scope=ScopeEnvelope(("https://allowed.test/base",)))
    driver = create_browser_driver(environment, policy=policy)

    assert driver is not None
    try:
        assert driver.request_guard is not None
        assert driver.request_guard("https://allowed.test/base/page") is True
        assert driver.request_guard("https://allowed.test/private") is False
        assert driver.request_guard("https://evil.test/base/page") is False
        assert driver.request_guard("about:blank") is True
    finally:
        driver.close_all()


def test_product_runtime_wires_approved_mcp_tools_into_remote_environment(
    tmp_path: Path,
) -> None:
    calls: list[dict[str, object]] = []
    status = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    connector = MCPConnectorStatus(
        server_id="competition-tools",
        enabled=True,
        transport="http",
        url="https://mcp.example.test/mcp",
        approval_status="approved",
        availability="configured",
        risk_level="low",
    )
    tool = MCPToolSchemaStatus(
        server_id="competition-tools",
        tool_name="inspect_artifact",
        title="Inspect artifact",
        description="Inspect a challenge artifact through the remote tool service.",
        input_schema={
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
        annotations={"readOnlyHint": True},
        schema_hash="fixture-schema-hash",
        availability="available_with_server",
        callable=True,
    )
    catalog = SimpleNamespace(connectors=(connector,), tool_schemas=(tool,))

    class Caller:
        def call(self, actual_connector, actual_tool, request):
            calls.append(
                {
                    "connector": actual_connector.server_id,
                    "tool": actual_tool.tool_name,
                    "arguments": request.arguments,
                    "agent_role": request.agent_role,
                    "project_id": request.project_id,
                }
            )
            return SimpleNamespace(
                status="called",
                error="",
                result={"content": "remote artifact inspected"},
            )

    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
        default_environment=ExecutionEnvironmentSpec(
            environment_id="mcp-only",
            kind=ExecutionEnvironmentKind.REMOTE_MCP,
            limits={
                "available_providers": ["remote_mcp"],
                "approval_policy": "auto",
            },
        ),
        mcp_config_store=SimpleNamespace(response=lambda: catalog),
        mcp_tool_caller=Caller(),
    )
    request = RuntimeV3RunRequest(
        objective="Inspect the remote artifact.",
        project_id="proj-mcp",
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
    )
    task = manager._task_for("run-mcp-product", request)
    bundle = manager._production_bundle(task, request)
    capability = next(
        item for item in bundle.capabilities if item.capability_id.startswith("mcp.")
    )
    observation = bundle.tools.runtime.execute(
        run_id="run-mcp-product",
        step=1,
        task=task,
        capability_id=capability.capability_id,
        arguments={"target": "https://target.test/artifact"},
    )

    assert task.capability_packs[-1] == "mcp"
    assert capability.provider_chain[0].value == "remote_mcp"
    assert capability.requires_scope is True
    assert capability.scope_type == "network"
    assert capability.metadata["target_argument"] == "target"
    assert observation.status == "ok"
    assert observation.summary == "remote artifact inspected"
    assert observation.payload["content"] == "remote artifact inspected"
    assert capability.effect_class.value == "read_only"
    assert calls == [
        {
            "connector": "competition-tools",
            "tool": "inspect_artifact",
            "arguments": {"target": "https://target.test/artifact"},
            "agent_role": task.agent_profile.role if task.agent_profile else "main_agent",
            "project_id": "proj-mcp",
        }
    ]
    denied = bundle.tools.runtime.execute(
        run_id="run-mcp-product",
        step=2,
        task=task,
        capability_id=capability.capability_id,
        arguments={"target": "https://outside.test/artifact"},
    )
    assert denied.error_code is ActionErrorCode.SCOPE_DENIED
    assert len(calls) == 1
    manager.store.close()


def test_mcp_effect_is_fail_closed_without_explicit_read_only_hint() -> None:
    connector = SimpleNamespace(risk_level="low")

    assert (
        mcp_effect_class(SimpleNamespace(annotations=None), connector)
        is EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert (
        mcp_effect_class(
            SimpleNamespace(annotations={"readOnlyHint": True}), connector
        )
        is EffectClass.READ_ONLY
    )
    assert (
        mcp_effect_class(
            SimpleNamespace(
                annotations={"readOnlyHint": True, "destructiveHint": True}
            ),
            connector,
        )
        is EffectClass.EXTERNAL_SIDE_EFFECT
    )
    assert (
        mcp_effect_class(
            SimpleNamespace(annotations={"readOnlyHint": "true"}),
            connector,
        )
        is EffectClass.EXTERNAL_SIDE_EFFECT
    )


def test_product_runtime_compiles_ctf_adapter_and_official_evaluator(
    tmp_path: Path,
) -> None:
    status = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    registry = AdapterRegistry()
    registry.register(
        TaskAdapterSpec(
            adapter_id="fixture-ctf",
            task_type="ctf",
            objective="Recover and submit the challenge flag.",
            target="https://target.test/challenge",
            environment_id="fixture-environment",
            capability_packs=("web-api", "exec-whitebox"),
            outcome_contract=OutcomeContract(
                outcome_id="outcome-fixture-ctf",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            evaluator=EvaluatorContract(
                evaluator_id="fixture-oracle",
                submission=SubmissionContract(
                    url="https://oracle.test/submit",
                    body_template={"flag": "{{solution}}"},
                ),
                response=EvaluatorResponseContract(),
                scope_targets=("https://oracle.test",),
            ),
            termination=TerminationContract(mode="evaluator"),
        )
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
        adapter_registry=registry,
    )
    request = RuntimeV3RunRequest(
        objective="Launch the configured CTF adapter.",
        target="https://target.test/challenge",
        task_type="ctf",
        scope_targets=(
            "https://target.test/challenge",
        ),
        environment=ExecutionEnvironmentSpec(
            environment_id="fixture-environment",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        adapter_id="fixture-ctf",
    )

    task = manager._task_for("run-ctf-adapter", request)
    bundle = manager._production_bundle(task, request)

    assert task.task_type == "ctf"
    assert task.adapter_id == "fixture-ctf"
    assert task.outcome_contract is not None
    assert task.outcome_contract.evaluator_required is True
    assert bundle.evaluator is not None
    with pytest.raises(ValueError, match="environment_id"):
        manager._task_for(
            "run-ctf-adapter-mismatch",
            request.model_copy(
                update={
                    "environment": ExecutionEnvironmentSpec(
                        environment_id="wrong-environment",
                        kind=ExecutionEnvironmentKind.LOCAL_VM,
                    )
                }
            ),
        )
    manager.store.close()


def test_product_runtime_enforces_adapter_target_binding_modes(
    tmp_path: Path,
) -> None:
    registry = AdapterRegistry()
    registry.register(
        TaskAdapterSpec(
            adapter_id="fixture-workspace-only",
            task_type="general",
            objective="Analyze local materials without a network target.",
            target_mode="none",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-workspace-only",
                kind=OutcomeKind.OPEN_ENDED,
                evaluator_required=False,
            ),
        )
    )
    registry.register(
        TaskAdapterSpec(
            adapter_id="fixture-dynamic-target",
            task_type="general",
            objective="Analyze the explicit run target.",
            target_mode="dynamic",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-dynamic-target",
                kind=OutcomeKind.OPEN_ENDED,
                evaluator_required=False,
            ),
        )
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
        adapter_registry=registry,
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="fixture-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )

    workspace_request = RuntimeV3RunRequest(
        objective="Analyze local materials.",
        target="",
        task_type="general",
        environment=environment,
        adapter_id="fixture-workspace-only",
    )
    workspace_task = manager._task_for("run-workspace-only", workspace_request)
    assert workspace_task.target == ""
    assert workspace_task.metadata["target_mode"] == "none"

    with pytest.raises(ValueError, match="workspace-only adapter"):
        manager._task_for(
            "run-workspace-target-rejected",
            workspace_request.model_copy(update={"target": "https://target.test"}),
        )

    dynamic_request = RuntimeV3RunRequest(
        objective="Analyze the explicit target.",
        target="",
        task_type="general",
        environment=environment,
        adapter_id="fixture-dynamic-target",
    )
    dynamic_without_target = manager._task_for(
        "run-dynamic-target-missing", dynamic_request
    )
    assert dynamic_without_target.target == ""

    dynamic_task = manager._task_for(
        "run-dynamic-target",
        dynamic_request.model_copy(
            update={
                "target": "https://target.test/path",
                "scope_targets": ("https://target.test",),
            }
        ),
    )
    assert dynamic_task.target == "https://target.test/path"
    manager.store.close()


def test_product_runtime_seeds_declarative_task_package_into_run_workspace(
    tmp_path: Path,
) -> None:
    package_root = tmp_path / "packages"
    package = package_root / "challenge-a"
    package.mkdir(parents=True)
    (package / "challenge.txt").write_text("flag{fixture}", encoding="utf-8")
    status = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        package_directory=package_root,
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
    )
    request = RuntimeV3RunRequest(
        objective="Read the packaged challenge.",
        target="",
        task_type="general",
        task_package="challenge-a",
    )
    task = manager._task_for("run-package", request)
    manager._production_bundle(task, request)

    seeded = tmp_path / "workspaces" / task.task_id / "challenge.txt"
    assert seeded.read_text(encoding="utf-8") == "flag{fixture}"

    with pytest.raises(ValueError, match="package"):
        manager._production_bundle(
            task.model_copy(
                update={
                    "metadata": {
                        **task.metadata,
                        "task_package": "../escape",
                    }
                }
            ),
            request,
        )
    manager.store.close()


def test_task_package_symlink_escape_is_rejected_before_staging(
    tmp_path: Path,
) -> None:
    package_root = tmp_path / "packages"
    package = package_root / "challenge-link"
    package.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("must-not-stage", encoding="utf-8")
    try:
        (package / "outside").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable: {type(exc).__name__}")
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        package_directory=package_root,
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    task = TaskSpec(
        task_id="task-package-link",
        objective="Reject package symlinks.",
        metadata={"task_package": "challenge-link"},
    )

    with pytest.raises(ValueError, match="symbolic links"):
        manager._seed_task_package(tmp_path / "staged", task)

    manager.store.close()


def test_manager_reports_generic_platform_crash_without_mislabeling_provider(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    def broken_bundle(_task, _request):
        raise RuntimeError("platform assembly exploded")

    outcome = manager.run_sync(
        RuntimeV3RunRequest(objective="Trigger a platform crash."),
        run_id="run-platform-crash",
        bundle_factory=broken_bundle,
    )

    assert outcome.status == RunStatus.FAILED
    assert outcome.reason == TerminationReason.PLATFORM_FAILED
    assert (
        store.run_row("run-platform-crash")["terminal_reason"]
        == "platform_failed"
    )
    store.close()


def test_product_artifact_reader_returns_only_run_bound_verified_content(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Store an artifact.",
        task_type="general",
    )
    task = manager._task_for("run-artifact", request)
    manager.store.create_run("run-artifact", task)
    store = ArtifactStore(tmp_path / "artifacts" / task.task_id)
    artifact = store.write(
        b"verified artifact content",
        media_type="text/plain",
        summary="fixture artifact",
    )
    observation = Observation(
        observation_id="obs-artifact",
        run_id="run-artifact",
        step=0,
        kind="artifact",
        summary="artifact",
        artifact_refs=(artifact,),
    )
    manager.store.append_event(
        "run-artifact",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="artifact-observation",
    )

    content, media_type = manager.artifact_content(
        "run-artifact",
        artifact.artifact_id,
    )

    assert content == b"verified artifact content"
    assert media_type == "text/plain"
    download_content, download_type, filename = manager.artifact_download(
        "run-artifact",
        artifact.artifact_id,
    )
    assert download_content == content
    assert download_type == media_type
    assert filename == f"fixture-artifact-{artifact.sha256[:12]}.txt"
    with pytest.raises(KeyError):
        manager.artifact_content("run-artifact", "artifact-unknown")
    manager.store.close()


def test_background_start_creates_the_run_before_returning_and_reports_completion(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    completed = threading.Event()
    outcomes = []
    request = RuntimeV3RunRequest(
        objective="Read the fixture.",
        target="https://target.test",
    )

    run_id = manager.start(
        request,
        run_id="v3-background",
        bundle_factory=lambda task, run: _bundle(),
        on_finished=lambda outcome: (outcomes.append(outcome), completed.set()),
    )

    assert run_id == "v3-background"
    assert RunEventType.RUN_CREATED in {
        event.event_type for event in manager.store.events("v3-background")
    }
    assert completed.wait(timeout=5)
    assert outcomes[0].status == RunStatus.SUCCEEDED
    manager.store.close()


def test_manager_compiles_non_evaluator_outcome_contract(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    task = manager._task_for(
        "v3-web",
        RuntimeV3RunRequest(
            objective="Assess the target.",
            target="https://target.test",
            task_type="web",
        ),
    )

    assert task.outcome_contract is not None
    assert task.outcome_contract.kind == OutcomeKind.WEB
    assert task.outcome_contract.cleanup_required is True
    manager.store.close()


def test_manager_rejects_benchmark_without_adapter_before_creating_a_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    with pytest.raises(ValueError, match="adapter and evaluator"):
        manager.start(
            RuntimeV3RunRequest(
                objective="Submit the benchmark proof.",
                task_type="benchmark",
            ),
            run_id="v3-benchmark",
        )

    assert not store.list_runs()
    store.close()


def test_finish_requires_an_accepted_semantic_claim() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs

            class Result:
                message = {
                    "content": '{"status":"accepted","reason":"objective satisfied"}'
                }

            return Result()

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-verifier",
        observation_id="obs-verifier",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-verifier",
            run_id="run-verifier",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        Provider(),
        model_identity="objective-verifier",
    )
    task = TaskSpec(task_id="task-verifier", objective="Verify evidence.")
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    assert verifier.verify(task, action, ()).status == "pending"

    claim = ledger.submit_claim(
        run_id="run-verifier",
        step=1,
        summary="The response contains the expected marker.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            reason="exact evidence supports the claim",
            evidence_refs=(evidence.evidence_id,),
            judge_id="judge-verifier",
        ),
    )

    verification = verifier.verify(task, action, ())
    assert verification.status == "accepted"
    assert verification.evidence_refs == (evidence.evidence_id,)


def test_accepted_claim_does_not_implicitly_complete_an_unrelated_objective() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs

            class Result:
                message = {
                    "content": (
                        '{"status":"rejected","reason":"claim is unrelated to the '
                        'requested objective"}'
                    )
                }

            return Result()

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-unrelated",
        observation_id="obs-unrelated",
        target="https://target.test",
        kind="http_response",
        summary="server header observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-unrelated",
            run_id="run-unrelated",
            step=0,
            kind="http_response",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    claim = ledger.submit_claim(
        run_id="run-unrelated",
        step=1,
        summary="The server returns a header.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            evidence_refs=(evidence.evidence_id,),
            judge_id="judge-unrelated",
        ),
    )
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        Provider(),
        model_identity="objective-verifier",
    )

    result = verifier.verify(
        TaskSpec(
            task_id="task-unrelated",
            objective="Prove command execution on the target.",
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="header seen"),
        (),
    )

    assert result.status == "rejected"
    assert "unrelated" in result.message


def test_objective_verifier_enforces_required_evidence_kinds() -> None:
    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-http-only",
        observation_id="obs-http-only",
        target="https://target.test",
        kind="http_response",
        summary="HTTP response captured",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-http-only",
            run_id="run-required-evidence",
            step=0,
            kind="http_response",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    claim = ledger.submit_claim(
        run_id="run-required-evidence",
        step=1,
        summary="The endpoint responded.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            evidence_refs=(evidence.evidence_id,),
            judge_id="judge-required-evidence",
        ),
    )

    class ProviderMustNotRun:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            raise AssertionError(
                "provider must not run when required evidence is absent"
            )

    verifier = ModelBackedOutcomeVerifier(
        ledger,
        ProviderMustNotRun(),
        model_identity="objective-verifier",
    )
    result = verifier.verify(
        TaskSpec(
            task_id="task-required-evidence",
            objective="Prove command execution.",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-required-evidence",
                kind=OutcomeKind.WEB,
                required_evidence_kinds=("command_output",),
            ),
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="HTTP response seen"),
        (),
    )

    assert result.status == "pending"
    assert "command_output" in result.message


def test_model_judge_records_prompt_hash_and_identity() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs

            class Result:
                message = {
                    "content": '{"status":"accepted","reason":"evidence matches"}'
                }

            return Result()

    judge = ModelBackedJudge(Provider(), model_identity="judge-model")
    decision = judge.judge(
        Claim(
            claim_id="claim-judge",
            run_id="run-judge",
            step=1,
            summary="Exact claim",
            evidence_refs=("evidence-judge",),
        ),
        ({"evidence_id": "evidence-judge"},),
    )

    assert decision.status == "accepted"
    assert decision.judge_id == "model:judge-model"
    assert len(decision.prompt_sha256) == 64


def test_judge_and_verifier_meter_the_actual_fallback_route() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            return SimpleNamespace(
                message={
                    "content": '{"status":"accepted","reason":"fallback route accepted"}'
                },
                usage={
                    "prompt_tokens": 100,
                    "completion_tokens": 20,
                    "cached_prompt_tokens": 40,
                },
                raw={
                    "_netsec_llm_route": {
                        "provider": "fallback-provider",
                        "model": "fallback-model",
                        "label": "fallback_1",
                    }
                },
            )

    charged: list[tuple[str, str]] = []

    def estimator(
        provider: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int,
    ) -> float:
        del prompt_tokens, completion_tokens, cached_tokens
        charged.append((provider, model))
        return 1.75

    judge = ModelBackedJudge(
        Provider(),
        provider_identity="primary-provider",
        model_identity="primary-model",
        cost_estimator=estimator,
    )
    decision = judge.judge(
        Claim(
            claim_id="claim-fallback",
            run_id="run-fallback",
            step=1,
            summary="The fallback response supports the claim.",
            evidence_refs=("evidence-fallback",),
        ),
        ({"evidence_id": "evidence-fallback", "summary": "observed"},),
    )

    assert decision.status == "accepted"
    assert decision.model_identity == "fallback-model"
    assert decision.judge_id == "model:fallback-model"
    assert judge.last_usage["provider"] == "fallback-provider"
    assert judge.last_usage["model"] == "fallback-model"
    assert judge.last_usage["estimated_cost_usd"] == 1.75

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-fallback",
        observation_id="obs-fallback",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-fallback",
            run_id="run-fallback",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    claim = ledger.submit_claim(
        run_id="run-fallback",
        step=1,
        summary="The response is evidence-bound.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            reason="supported",
            evidence_refs=(evidence.evidence_id,),
            judge_id="fixture-judge",
        ),
    )
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        Provider(),
        provider_identity="primary-verifier-provider",
        model_identity="primary-verifier-model",
        cost_estimator=estimator,
    )
    verification = verifier.verify(
        TaskSpec(task_id="task-fallback", objective="Verify the fallback route."),
        AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        (),
    )

    assert verification.status == "accepted"
    assert verifier.last_usage["provider"] == "fallback-provider"
    assert verifier.last_usage["model"] == "fallback-model"
    assert verifier.last_usage["estimated_cost_usd"] == 1.75
    assert verifier.last_decision["provider_identity"] == "fallback-provider"
    assert verifier.last_decision["model_identity"] == "fallback-model"
    assert charged == [
        ("fallback-provider", "fallback-model"),
        ("fallback-provider", "fallback-model"),
    ]


def test_manager_pause_resume_releases_and_reacquires_the_lease(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    entered = threading.Event()
    release = threading.Event()
    factory_calls = 0

    def factory(task, request):
        nonlocal factory_calls
        del task, request
        factory_calls += 1
        if factory_calls == 1:
            return _bundle(BlockingModel(entered, release))
        return _bundle(FinishModel())

    request = RuntimeV3RunRequest(
        objective="Pause and resume the run.",
        target="https://target.test",
        max_steps=8,
    )
    run_id = manager.start(request, run_id="v3-pause", bundle_factory=factory)
    assert entered.wait(timeout=5)
    paused_summaries = []
    pauser = threading.Thread(
        target=lambda: paused_summaries.append(manager.pause(run_id))
    )
    pauser.start()
    deadline = time.monotonic() + 5
    while manager._controls.get(run_id) != "pause" and time.monotonic() < deadline:
        time.sleep(0.01)
    release.set()
    pauser.join(timeout=5)

    assert paused_summaries[-1].status == RunStatus.PAUSED
    replacement = store.acquire_lease(run_id, "replacement-worker")
    store.release_lease(replacement)

    manager.resume(run_id)
    deadline = time.monotonic() + 5
    status = RunStatus.RUNNING
    while time.monotonic() < deadline:
        status = RuntimeV3ViewModelProjector().project(run_id, store).summary.status
        if status in {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.PARTIAL}:
            break
        time.sleep(0.01)
    assert status == RunStatus.SUCCEEDED
    store.close()


def test_single_writer_lease_and_cancel_control(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    first = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    second = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    entered = threading.Event()
    release = threading.Event()
    request = RuntimeV3RunRequest(
        objective="Cancel the run.",
        target="https://target.test",
        max_steps=8,
    )
    run_id = first.start(
        request,
        run_id="v3-cancel",
        bundle_factory=lambda task, run: _bundle(BlockingModel(entered, release)),
    )
    assert entered.wait(timeout=5)

    with pytest.raises(LeaseConflict):
        second.start(request, run_id=run_id)

    cancelled = []
    canceller = threading.Thread(target=lambda: cancelled.append(first.cancel(run_id)))
    canceller.start()
    deadline = time.monotonic() + 5
    while first._controls.get(run_id) != "cancel" and time.monotonic() < deadline:
        time.sleep(0.01)
    release.set()
    canceller.join(timeout=5)

    assert cancelled[-1].status == RunStatus.CANCELLED
    replacement = store.acquire_lease(run_id, "replacement-worker")
    store.release_lease(replacement)
    store.close()


def test_lease_renewal_retries_transient_failure_without_cancelling(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import netsec_control_plane.runtime_v3_execution as execution_module

    monkeypatch.setattr(execution_module, "LEASE_RENEW_SECONDS", 0.01)
    monkeypatch.setattr(execution_module, "LEASE_RENEW_RETRY_SECONDS", 0.01)
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "lease-retry",
        TaskSpec(
            task_id="task-lease-retry",
            objective="Keep the lease through transient store failures.",
            task_type="general",
        ),
    )
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    original_acquire = store.acquire_lease
    calls = 0

    def flaky_acquire(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls in {2, 3}:
            raise RuntimeError("temporary sqlite contention")
        return original_acquire(*args, **kwargs)

    monkeypatch.setattr(store, "acquire_lease", flaky_acquire)
    manager._acquire_lease("lease-retry")
    initial = manager._leases["lease-retry"]
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        current = manager._leases.get("lease-retry")
        if (
            calls >= 4
            and current is not None
            and current.expires_at > initial.expires_at
        ):
            break
        time.sleep(0.01)

    assert calls >= 4
    assert manager._leases["lease-retry"].revision == initial.revision
    assert manager._leases["lease-retry"].expires_at > initial.expires_at
    assert "cancel" not in manager._controls
    manager._release_lease("lease-retry")
    replacement = original_acquire("lease-retry", "replacement-worker")
    store.release_lease(replacement)
    store.close()


def test_fenced_worker_cannot_append_terminal_or_rebind_control_task(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from datetime import datetime, timedelta, timezone

    import agent.runtime.event_store as event_store_module
    import netsec_control_plane.runtime_v3_execution as execution_module
    from netsec_control_plane.runtime_v3_execution import RuntimeV3ExecutionSpec

    base = datetime(2026, 12, 18, tzinfo=timezone.utc)
    monkeypatch.setattr(event_store_module, "_utc_now", lambda: base)
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-fenced-worker",
        objective="Prevent stale workers from closing a run.",
        task_type="general",
    )
    store.create_run("fenced-worker", task)
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    manager._acquire_lease("fenced-worker")
    monkeypatch.setattr(
        event_store_module,
        "_utc_now",
        lambda: base + timedelta(seconds=execution_module.LEASE_TTL_SECONDS + 1),
    )
    replacement = store.acquire_lease("fenced-worker", "other-worker")
    callbacks: list[RuntimeV3ExecutionOutcome] = []

    def fail_bundle(task, request):
        del task, request
        raise RuntimeError("stale worker failed after takeover")

    outcome = manager._execute(
        RuntimeV3ExecutionSpec(
            "fenced-worker",
            RuntimeV3RunRequest(
                objective=task.objective,
                task_type=task.task_type,
            ),
        ),
        task=task,
        on_finished=callbacks.append,
        bundle_factory=fail_bundle,
    )

    assert outcome.status == RunStatus.FAILED
    assert callbacks == []
    assert not any(
        event.event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}
        for event in store.events("fenced-worker")
    )
    store.release_lease(replacement)
    store.close()


def test_cancel_paused_run_uses_persisted_identity_and_preserves_evidence(
    tmp_path: Path,
) -> None:
    class PauseAfterEvidenceModel:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.ASK, question="Pause for operator."),
            ]

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            return self.actions.pop(0)

    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    def old_provider(_role: str) -> dict[str, object]:
        return {
            "configured": True,
            "provider": "old-provider",
            "model": "old-model",
        }
    first = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=old_provider,
        secret_provider=lambda: {},
    )
    run_id = first.start(
        RuntimeV3RunRequest(
            objective="Pause with evidence, then retire the run.",
            target="https://target.test",
            max_steps=6,
        ),
        run_id="v3-cancel-paused",
        bundle_factory=lambda task, run: _bundle(PauseAfterEvidenceModel()),
    )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        summary = RuntimeV3ViewModelProjector().project(run_id, store).summary
        if summary.status == RunStatus.PAUSED and run_id not in first._threads:
            break
        time.sleep(0.01)
    else:
        raise AssertionError("run did not reach an idle paused state")
    assert summary.evidence_count == 1
    original_bindings = store.task(run_id).metadata["model_bindings"]
    assert original_bindings["planner"]["model"] == "old-model"

    second = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {
            "configured": True,
            "provider": "new-provider",
            "model": "new-model",
        },
        secret_provider=lambda: {},
    )
    notified: list[str] = []
    second.add_terminal_observer(notified.append)

    cancelled = second.cancel(run_id, reason="retired_old_acceptance")

    assert cancelled.status == RunStatus.CANCELLED
    assert cancelled.evidence_count == 1
    assert notified == [run_id]
    events = store.events(run_id)
    assert any(item.event_type == RunEventType.RUN_CANCELLED for item in events)
    assert not any(item.event_type == RunEventType.RUN_RESUMED for item in events)
    assert store.task(run_id).metadata["model_bindings"] == original_bindings
    replacement = store.acquire_lease(run_id, "replacement-worker")
    store.release_lease(replacement)
    store.close()


def test_cancel_does_not_rewrite_an_already_terminal_run(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    outcome = manager.run_sync(
        RuntimeV3RunRequest(
            objective="Finish normally.",
            target="https://target.test",
            max_steps=4,
        ),
        run_id="v3-terminal-noop",
        bundle_factory=lambda task, run: _bundle(),
    )
    assert outcome.status == RunStatus.SUCCEEDED

    summary = manager.cancel("v3-terminal-noop", reason="late_cancel")

    assert summary.status == RunStatus.SUCCEEDED
    assert not any(
        item.event_type == RunEventType.RUN_CANCELLED
        for item in store.events("v3-terminal-noop")
    )
    store.close()


def test_recover_running_rehydrates_nonterminal_runs_on_startup(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-recover",
        objective="Recover after restart.",
        target="https://target.test",
        metadata={
            "project_id": "eng-recover",
            "scope_targets": ["https://target.test"],
            "max_steps": 8,
        },
    )
    store.create_run("v3-recover", task)
    store.append_event(
        "v3-recover",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="started",
    )
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    starts: list[tuple[str, str]] = []

    def fake_start(request, *, run_id="", **kwargs):
        del kwargs
        starts.append((run_id, request.objective))
        return run_id

    monkeypatch.setattr(manager, "start", fake_start)

    assert manager.recover_running() == ("v3-recover",)
    assert starts == [("v3-recover", "Recover after restart.")]
    store.close()


def test_manager_approval_decision_is_durable(tmp_path: Path) -> None:
    read_capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read fixture baseline state.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="none",
        effect_class=EffectClass.READ_ONLY,
    )
    capability = CapabilityDescriptor(
        capability_id="fixture.write",
        domains=("fixture",),
        description="Apply a fixture mutation.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="none",
        effect_class=EffectClass.MUTATING,
        risk="high",
    )
    registry = CapabilityRegistry((read_capability, capability), {})

    def read_handler(arguments, task, provider):
        del arguments, provider
        return {
            "kind": "fixture_read",
            "status": "ok",
            "summary": "baseline read",
            "target": task.target,
            "payload": {"state": "baseline"},
        }

    def write_handler(arguments, task, provider):
        del arguments, provider
        return {
            "kind": "mutation",
            "status": "ok",
            "summary": "mutation requested",
            "target": task.target,
            "payload": {"state": "changed"},
        }

    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        read_handler,
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        write_handler,
    )
    tool_runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    def factory(task, request):
        del request
        return RuntimeV3ExecutionBundle(
            model=ApprovalModel(),
            tools=ToolRuntimeAdapter(tool_runtime),
            capabilities=registry.capabilities_for_task(task),
            verifier=FixtureVerifier(),
            judge=FixtureJudge(),
            evidence_ledger=EvidenceLedger(),
            approval_gate=tool_runtime.approvals,
        )

    run_id = manager.start(
        RuntimeV3RunRequest(
            objective="Await approval.",
            target="https://target.test",
            task_type="general",
            capability_packs=("fixture",),
            max_steps=5,
        ),
        run_id="v3-approval",
        bundle_factory=factory,
    )
    deadline = time.monotonic() + 5
    while (
        RuntimeV3ViewModelProjector().project(run_id, store).summary.status
        != RunStatus.PAUSED
        and time.monotonic() < deadline
    ):
        time.sleep(0.01)
    events = store.events(run_id)
    requested = next(
        event for event in events if event.event_type == RunEventType.APPROVAL_REQUESTED
    )
    approval_id = str(requested.payload["approval_id"])
    assert requested.payload["scope_hash"]
    assert requested.payload["expires_at"]

    lease_deadline = time.monotonic() + 5
    while True:
        try:
            probe = store.acquire_lease(run_id, "lease-release-probe")
        except LeaseConflict:
            if time.monotonic() >= lease_deadline:
                raise
            time.sleep(0.01)
            continue
        store.release_lease(probe)
        break

    restarted = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    restarted._production_bundle = lambda task, request: factory(task, request)
    restarted.decide_approval(run_id, approval_id, approved=True)

    assert any(
        event.event_type == RunEventType.APPROVAL_DECIDED
        and event.payload["approval_id"] == approval_id
        for event in store.events(run_id)
    )
    store.close()


def test_manager_sustained_operation_continues_bounded_runs_and_persists(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        objective="Continue one bounded run after another.",
        target="https://target.test",
        task_type="general",
        continuity_mode="sustained",
        max_steps=8,
    )
    operation = manager.start_sustained(
        request,
        operation_id="op-manager",
        policy=SustainedOperationPolicy(
            max_runs=2,
            max_total_steps=20,
            max_duration_seconds=3600,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
        bundle_factory=lambda task, run: _bundle(),
    )
    assert [run.run_id for run in operation.runs] == ["op-manager-run-001"]

    def wait_for_run(run_id: str) -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = RuntimeV3ViewModelProjector().project(
                run_id, store
            ).summary.status
            if status in {
                RunStatus.SUCCEEDED,
                RunStatus.PARTIAL,
                RunStatus.FAILED,
                RunStatus.CANCELLED,
            }:
                return
            time.sleep(0.01)
        raise AssertionError(f"run did not finish: {run_id}")

    wait_for_run("op-manager-run-001")
    manager.tick_sustained_operations()
    assert [
        run.run_id for run in manager.sustained_operation("op-manager").runs
    ] == ["op-manager-run-001", "op-manager-run-002"]

    wait_for_run("op-manager-run-002")
    manager.tick_sustained_operations()
    completed = manager.sustained_operation("op-manager")
    assert completed.state.status == OperationStatus.SUCCEEDED
    assert len(completed.runs) == 2
    assert completed.state.total_steps >= 2

    restarted = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    assert restarted.sustained_operation("op-manager").state.status == (
        OperationStatus.SUCCEEDED
    )
    assert restarted.tick_sustained_operations() == ()
    assert len(restarted.sustained_operation("op-manager").runs) == 2
    store.close()


def test_manager_sustained_operation_resumes_after_durable_approval(
    tmp_path: Path,
) -> None:
    read_capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read fixture baseline state.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="none",
        effect_class=EffectClass.READ_ONLY,
    )
    write_capability = CapabilityDescriptor(
        capability_id="fixture.write",
        domains=("fixture",),
        description="Apply a fixture mutation.",
        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        scope_type="none",
        effect_class=EffectClass.MUTATING,
        risk="high",
    )
    registry = CapabilityRegistry((read_capability, write_capability), {})

    def read_handler(arguments, task, provider):
        del arguments, provider
        return {
            "kind": "fixture_read",
            "status": "ok",
            "summary": "baseline read",
            "target": task.target,
            "payload": {"state": "baseline"},
        }

    def write_handler(arguments, task, provider):
        del arguments, provider
        return {
            "kind": "mutation",
            "status": "ok",
            "summary": "mutation requested",
            "target": task.target,
            "payload": {"state": "changed"},
        }

    registry.register_handler(
        "fixture.read", CapabilityProviderKind.PYTHON_RUNTIME, read_handler
    )
    registry.register_handler(
        "fixture.write", CapabilityProviderKind.PYTHON_RUNTIME, write_handler
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    class WriteThenAsk:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Stop after approval."),
            ]

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            return self.actions.pop(0)

    calls = 0

    def factory(task, request):
        nonlocal calls
        del request
        calls += 1
        model = ApprovalModel() if calls == 1 else WriteThenAsk()
        return RuntimeV3ExecutionBundle(
            model=model,
            tools=ToolRuntimeAdapter(runtime),
            capabilities=registry.capabilities_for_task(task),
            verifier=FixtureVerifier(),
            judge=FixtureJudge(),
            evidence_ledger=EvidenceLedger(),
            approval_gate=runtime.approvals,
        )

    operation = manager.start_sustained(
        RuntimeV3RunRequest(
            objective="Await approval, then continue this bounded run.",
            target="https://target.test",
            task_type="general",
            continuity_mode="sustained",
            capability_packs=("fixture",),
            max_steps=8,
        ),
        operation_id="op-approval",
        policy=SustainedOperationPolicy(max_runs=1),
        bundle_factory=factory,
    )
    run_id = operation.runs[0].run_id
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if store.run_row(run_id)["terminal_reason"] == "awaiting_approval":
            break
        time.sleep(0.01)
    else:
        raise AssertionError("approval-pending run did not pause")

    manager.tick_sustained_operations()
    waiting = manager.sustained_operation("op-approval")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.signal == "approval_decided"
    requested = next(
        event
        for event in store.events(run_id)
        if event.event_type == RunEventType.APPROVAL_REQUESTED
    )
    approval_id = str(requested.payload["approval_id"])

    manager.decide_approval(run_id, approval_id, approved=True)
    manager.tick_sustained_operations()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if (
            store.run_row(run_id)["terminal_reason"] == "awaiting_user"
            and any(
                event.event_type == RunEventType.MUTATION_STARTED
                for event in store.events(run_id)
            )
        ):
            break
        time.sleep(0.01)
    else:
        row = store.run_row(run_id)
        raise AssertionError(
            "approved sustained run did not resume and execute: "
            f"row={(row['status'], row['terminal_reason'])} "
            f"operation={manager.sustained_operation('op-approval').state} "
            f"tail={[event.payload for event in store.events(run_id)[-4:]]}"
        )

    resumed = manager.sustained_operation("op-approval")
    assert len(resumed.runs) == 1
    # One bundle rebuild performs the durable approval decision; the next one
    # executes the resumed run.
    assert calls == 3
    assert any(
        event.event_type == RunEventType.RUN_RESUMED
        for event in store.events(run_id)
    )
    store.close()


def test_native_tool_descriptions_expose_effect_class_and_cleanup_obligations() -> None:
    effectful = CapabilityDescriptor(
        capability_id="fixture.side_effect",
        domains=("fixture",),
        description="Run a state-changing fixture command.",
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        risk="high",
        supports_cleanup=True,
    )
    read_only = CapabilityDescriptor(
        capability_id="fixture.read_only",
        domains=("fixture",),
        description="Read a bounded fixture value.",
    )

    catalog = native_action_tools(
        (ActionKind.TOOL,),
        (effectful, read_only),
    )
    by_name = {
        item["function"]["description"].split(":", 1)[0]: item["function"][
            "description"
        ]
        for item in catalog.tools
    }

    assert "[effect_class=external_side_effect; risk=high; requires baseline, compensating cleanup and same-target readback]" in by_name[
        "fixture.side_effect"
    ]
    assert "[effect_class=read_only; risk=low]" in by_name["fixture.read_only"]


def test_model_provider_adapter_retries_protocol_error_and_merges_usage() -> None:
    calls = 0

    class Call:
        def __init__(self) -> None:
            self.last_usage: dict[str, object] = {}

        def __call__(self, context, capabilities) -> AgentAction:
            nonlocal calls
            del context, capabilities
            calls += 1
            if calls == 1:
                self.last_usage = {
                    "prompt_tokens": 100,
                    "cached_prompt_tokens": 40,
                    "uncached_prompt_tokens": 60,
                    "completion_tokens": 10,
                    "estimated_cost_usd": 0.001,
                    "provider": "fixture",
                    "model": "fixture-flash",
                }
                raise ModelProtocolError("model returned no native tool call")
            self.last_usage = {
                "prompt_tokens": 120,
                "cached_prompt_tokens": 100,
                "uncached_prompt_tokens": 20,
                "completion_tokens": 5,
                "estimated_cost_usd": 0.002,
                "provider": "fixture",
                "model": "fixture-flash",
            }
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    adapter = ModelProviderAdapter(call=Call(), max_attempts=2)
    action = adapter.decide(
        ModelVisibleContext(
            run_id="run-protocol-retry",
            step=1,
            objective="Retry a malformed model response.",
        ),
        (),
    )

    assert calls == 2
    assert action.kind == ActionKind.FINISH
    assert adapter.last_usage["prompt_tokens"] == 220
    assert adapter.last_usage["cached_prompt_tokens"] == 140
    assert adapter.last_usage["uncached_prompt_tokens"] == 80
    assert adapter.last_usage["completion_tokens"] == 15
    assert abs(float(adapter.last_usage["estimated_cost_usd"]) - 0.003) < 1e-9
