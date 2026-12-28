from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/web_intel",
):
    sys.path.insert(0, str(ROOT / relative))

from agent.verification.persisted_redaction import (  # noqa: E402
    redact_action_for_persistence,
    redact_persisted_value,
)
from agent.verification.evidence_redaction import (  # noqa: E402
    redact_evidence_text,
    redact_model_visible_value,
)
from agent.harness.context import _redact as _redact_context_text  # noqa: E402
from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    EvaluatorFeedback,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Finding,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class _QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context, capabilities):
        del context, capabilities
        return self.actions.pop(0)


class _AcceptedEvaluator:
    def submit(self, task, action, observations) -> EvaluatorFeedback:
        del task, action, observations
        return EvaluatorFeedback(status="accepted", message="fixture accepted")


class _RejectedEvaluator:
    def submit(self, task, action, observations) -> EvaluatorFeedback:
        del task, action, observations
        return EvaluatorFeedback(status="rejected", message="fixture rejected")


def _database_bytes(root: Path, name: str = "runtime.sqlite3") -> bytes:
    return b"".join(
        path.read_bytes()
        for path in sorted(root.glob(f"{name}*"))
        if path.is_file()
    )


def test_action_v1_projection_redacts_credentials_and_submission_fields() -> None:
    action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="web.http.request",
        arguments={
            "url": "https://alice:url-secret@target.test/path?token=query-secret&q=1",
            "password": "password-secret",
            "headers": {
                "Authorization": "Bearer bearer-secret",
                "Cookie": "sid=cookie-secret",
            },
        },
    )
    redacted = redact_action_for_persistence(action)
    rendered = json.dumps(redacted)
    for marker in ("url-secret", "query-secret", "password-secret", "bearer-secret", "cookie-secret"):
        assert marker not in rendered
    assert redacted["arguments"]["password"] == "[REDACTED]"
    assert "token=[REDACTED]" in redacted["arguments"]["url"]
    assert "q=1" in redacted["arguments"]["url"]

    submit = AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="solution-secret-marker")
    submit_redacted = redact_action_for_persistence(submit)
    assert submit_redacted["solution"] == "[REDACTED]"
    assert "solution-secret-marker" not in json.dumps(submit_redacted)


def test_persisted_action_keeps_non_sensitive_probe_query_parameters() -> None:
    action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="web.http.request",
        arguments={
            "url": (
                "http://192.168.78.1:8800/items?"
                "id=1%27%20OR%20%271%27%3D%271&token=query-secret"
            )
        },
    )

    redacted = redact_action_for_persistence(action)
    url = redacted["arguments"]["url"]

    assert "id=1%27%20OR%20%271%27%3D%271" in url
    assert "token=[REDACTED]" in url
    assert "query-secret" not in json.dumps(redacted)


def test_redaction_does_not_corrupt_source_comparison_after_quoted_keyword() -> None:
    source = (
        'if user == "admin" and pwd == "password":\n'
        '    self._send(200, "<html>Welcome admin</html>")\n'
    )

    assert redact_evidence_text(source, 4096) == source
    assert _redact_context_text(source) == source


def test_kernel_event_checkpoint_and_transcript_never_persist_secret_markers(
    tmp_path: Path,
) -> None:
    class SecretTools:
        def __init__(self) -> None:
            descriptor = CapabilityDescriptor(
                capability_id="fixture.secret",
                domains=("fixture",),
                description="Security redaction fixture.",
                input_schema={
                    "url": {"type": "string", "required": True},
                    "password": {"type": "string", "required": False},
                    "headers": {"type": "object", "required": False},
                },
                scope_type="network",
                requires_scope=True,
                effect_class=EffectClass.READ_ONLY,
                risk="low",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            )
            self.registry = CapabilityRegistry((descriptor,), {})
            self.registry.register_handler(
                "fixture.secret",
                CapabilityProviderKind.PYTHON_RUNTIME,
                lambda arguments, task, provider: {
                    "kind": "fixture_secret",
                    "status": "ok",
                    "summary": "password=summary-secret Bearer summary-bearer",
                    "payload": {
                        "api_key": "payload-secret",
                        "note": "ok",
                    },
                },
            )
            self.runtime = ToolRuntime(
                registry=self.registry,
                environment=ExecutionEnvironmentSpec(
                    environment_id="redaction-local",
                    kind=ExecutionEnvironmentKind.LOCAL_VM,
                    network_policy="operator_trusted",
                ),
                policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
                artifacts=ArtifactStore(tmp_path / "artifacts"),
                approvals=InMemoryApprovalGate(auto_approve=True),
            )

    tools = SecretTools()
    target = "https://target.test/data?token=[REDACTED]&q=1"
    action_target = "https://target.test/data?token=target-secret&q=1"
    task = TaskSpec(
        task_id="task-persisted-redaction",
        objective="Exercise persisted action redaction.",
        task_type="general",
        target=target,
    )
    action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="fixture.secret",
        arguments={
            "url": action_target,
            "password": "action-password-secret",
            "headers": {
                "Authorization": "Bearer bearer-secret",
                "Cookie": "sid=cookie-secret",
            },
        },
    )
    model = _QueueModel(
        [
            action,
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="fixture observation complete",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="fixture done"),
        ]
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    kernel = AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(tools.runtime),
        capabilities=(tools.registry.capabilities_for_task(task)[0],),
        event_store=store,
        max_steps=6,
    )
    try:
        kernel.run(task, run_id="run-persisted-redaction")
        stored = json.dumps(
            [event.model_dump(mode="json") for event in store.events("run-persisted-redaction")],
            ensure_ascii=False,
        )
        transcript_text = json.dumps(
            kernel._transcripts.get("run-persisted-redaction", ()),
            ensure_ascii=False,
        )
    finally:
        store.close()

    markers = (
        "target-secret",
        "action-password-secret",
        "bearer-secret",
        "cookie-secret",
        "summary-secret",
        "summary-bearer",
        "payload-secret",
    )
    for marker in markers:
        assert marker not in stored, marker
        assert marker not in transcript_text, marker
        assert marker.encode("utf-8") not in _database_bytes(tmp_path), marker
    assert "[REDACTED]" in stored


def test_rejected_submission_never_persists_raw_answer(tmp_path: Path) -> None:
    task = TaskSpec(
        task_id="task-secret-submit",
        objective="Submit an answer.",
        task_type="ctf",
        target="https://target.test/challenge",
        outcome_contract=OutcomeContract(
            outcome_id="outcome-secret-submit",
            kind=OutcomeKind.CTF,
            evaluator_required=True,
        ),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    kernel = AgentKernel(
        model=_QueueModel(
            [
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="solution-secret-marker",
                ),
                AgentAction(kind=ActionKind.ASK, question="stop after rejection"),
            ]
        ),
        tools=None,
        capabilities=(),
        evaluator=_RejectedEvaluator(),
        event_store=store,
        max_steps=3,
    )
    try:
        result = kernel.run(task, run_id="run-secret-submit")
        stored = json.dumps(
            [event.model_dump(mode="json") for event in store.events("run-secret-submit")],
            ensure_ascii=False,
        )
    finally:
        store.close()

    assert result.status.value != "succeeded"
    assert "solution-secret-marker" not in stored
    assert "solution-secret-marker".encode("utf-8") not in _database_bytes(tmp_path)


def test_model_visible_redaction_preserves_target_flags_but_persistence_redacts_them() -> None:
    sample = (
        "Verification token: flag{v3_agent_browser_verified} "
        "password=context-secret api_key=sk-1234567890"
    )

    model_text = _redact_context_text(sample)
    assert "flag{v3_agent_browser_verified}" in model_text
    assert "context-secret" not in model_text
    assert "sk-1234567890" not in model_text
    assert "flag{v3_agent_browser_verified}" in redact_evidence_text(
        sample,
        preserve_flags=True,
    )

    visible = redact_model_visible_value(
        {
            "token": "flag{v3_agent_browser_verified}",
            "password": "context-secret",
            "output_excerpt": sample,
            "headers": {"Authorization": "Bearer bearer-secret"},
        }
    )
    visible_text = json.dumps(visible, ensure_ascii=False)
    assert visible["token"] == "flag{v3_agent_browser_verified}"
    assert "flag{v3_agent_browser_verified}" in visible["output_excerpt"]
    assert "context-secret" not in visible_text
    assert "bearer-secret" not in visible_text

    persisted = redact_persisted_value(
        {
            "token": "flag{v3_agent_browser_verified}",
            "output_excerpt": sample,
        }
    )
    persisted_text = json.dumps(persisted, ensure_ascii=False)
    assert "flag{v3_agent_browser_verified}" not in persisted_text
    assert "context-secret" not in persisted_text
    assert persisted["token"] == "[REDACTED]"


def test_kernel_model_context_receives_target_flag_while_event_store_redacts_it(
    tmp_path: Path,
) -> None:
    class FlagTools:
        def __init__(self) -> None:
            descriptor = CapabilityDescriptor(
                capability_id="fixture.flag",
                domains=("fixture",),
                description="Flag exposure fixture.",
                input_schema={
                    "url": {"type": "string", "required": True},
                },
                scope_type="network",
                requires_scope=True,
                effect_class=EffectClass.READ_ONLY,
                risk="low",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            )
            self.registry = CapabilityRegistry((descriptor,), {})
            self.registry.register_handler(
                "fixture.flag",
                CapabilityProviderKind.PYTHON_RUNTIME,
                lambda arguments, task, provider: {
                    "kind": "fixture_flag",
                    "status": "ok",
                    "summary": (
                        "Verification token: flag{v3_kernel_visible} "
                        "password=context-secret"
                    ),
                    "payload": {
                        "output_excerpt": (
                            "Verification token: flag{v3_kernel_visible} "
                            "password=context-secret"
                        ),
                    },
                },
            )
            self.runtime = ToolRuntime(
                registry=self.registry,
                environment=ExecutionEnvironmentSpec(
                    environment_id="flag-local",
                    kind=ExecutionEnvironmentKind.LOCAL_VM,
                    network_policy="operator_trusted",
                ),
                policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
                artifacts=ArtifactStore(tmp_path / "artifacts"),
                approvals=InMemoryApprovalGate(auto_approve=True),
            )

    class CaptureModel:
        def __init__(self) -> None:
            self.contexts: list[object] = []

        def decide(self, context, capabilities):
            del capabilities
            self.contexts.append(context)
            if len(self.contexts) == 1:
                return AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.flag",
                    arguments={"url": "https://target.test"},
                )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    class AcceptingVerifier:
        def verify(self, task, action, observations) -> VerificationResult:
            del task, action, observations
            return VerificationResult(status="accepted")

    tools = FlagTools()
    model = CaptureModel()
    task = TaskSpec(
        task_id="task-flag-visible",
        objective="Read the target token.",
        task_type="general",
        target="https://target.test",
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    kernel = AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(tools.runtime),
        capabilities=tools.registry.capabilities_for_task(task),
        event_store=store,
        verifier=AcceptingVerifier(),
        max_steps=4,
    )
    try:
        kernel.run(task, run_id="run-flag-visible")
        event_rows = [
            (
                str(getattr(event.event_type, "value", event.event_type)),
                event.model_dump(mode="json"),
            )
            for event in store.events("run-flag-visible")
        ]
    finally:
        store.close()

    assert len(model.contexts) >= 2
    second_context = json.dumps(
        model.contexts[1].model_dump(mode="json"),
        ensure_ascii=False,
    )
    assert "flag{v3_kernel_visible}" in second_context
    assert "context-secret" not in second_context
    report_text = json.dumps(
        [
            payload
            for event_type, payload in event_rows
            if event_type in {"report.started", "report.completed"}
        ],
        ensure_ascii=False,
    )
    durable_event_text = json.dumps(
        [
            payload
            for event_type, payload in event_rows
            if event_type not in {"report.started", "report.completed"}
        ],
        ensure_ascii=False,
    )
    assert "flag{v3_kernel_visible}" in report_text
    assert "flag{v3_kernel_visible}" not in durable_event_text
    assert "context-secret" not in durable_event_text
    assert "context-secret" not in report_text
    assert "context-secret".encode("utf-8") not in _database_bytes(tmp_path)


def test_judge_evidence_projection_preserves_target_flag_and_redacts_credentials() -> None:
    from types import SimpleNamespace

    from agent.kernel.evidence_projection import judge_evidence_payload
    from agent.verification.evidence import EvidenceLedger

    observation = Observation(
        observation_id="obs-flag-judge",
        run_id="run-flag-judge",
        step=0,
        kind="http_response",
        status="ok",
        target="https://target.test",
        trust_level="capability",
        source_capability="web.http.request",
        summary="Verification token: flag{v3_judge_visible} password=judge-secret",
        payload={
            "output_excerpt": (
                "Verification token: flag{v3_judge_visible} "
                "password=judge-secret"
            ),
            "headers": {"Authorization": "Bearer judge-bearer-secret"},
        },
    )
    ledger = EvidenceLedger()
    records = ledger.record_observation(observation)
    assert records
    claim = SimpleNamespace(evidence_refs=(records[0].evidence_id,))
    rows = judge_evidence_payload(ledger, claim, (observation,))
    rendered = json.dumps(rows, ensure_ascii=False)

    assert "flag{v3_judge_visible}" in rendered
    assert "judge-secret" not in rendered
    assert "judge-bearer-secret" not in rendered


def test_report_preserves_target_flag_and_redacts_credentials() -> None:
    from agent.verification.reporting import RuntimeReportBuilder

    task = TaskSpec(
        task_id="task-report-flag",
        objective="Report the target token.",
        task_type="general",
    )
    finding = Finding(
        finding_id="finding-report-flag",
        summary=(
            "Verification token: flag{v3_report_visible} "
            "password=report-secret"
        ),
        evidence_refs=("evidence-1",),
        verdict_ids=("verdict-1",),
    )
    report = RuntimeReportBuilder().build(
        run_id="run-report-flag",
        task=task,
        status=RunStatus.SUCCEEDED,
        reason=TerminationReason.OBJECTIVE_VERIFIED,
        observations=(),
        findings=(finding,),
    )

    assert "flag{v3_report_visible}" in report.markdown
    assert "report-secret" not in report.markdown
