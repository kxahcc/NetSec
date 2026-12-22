from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    EvidenceLedger,
    InMemoryApprovalGate,
    InProcessDelegationPort,
    PolicyEngine,
    RuntimeV3ContextBuilder,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.competition import CompetitionHarness  # noqa: E402
from netsec_runtime_v3_cli.competition_bundle import load_competition_bundle  # noqa: E402
from agent.runtime.operation_run_view import pending_mutation_ids  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    ContinuityMode,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    LiveMutationMode,
    LiveRawExecutionMode,
    Observation,
    RunEventType,
    RunStatus,
    TargetContext,
    TaskSpec,
    TerminationReason,
)
from tests.unit.r5_g51a_support import (  # noqa: E402
    ExhaustedReflectModel,
    MeteredQueueModel,
    RequiredEvidenceVerifier,
    evidence_bundle,
    delegation_bundle,
    SequenceEvaluator,
    trace_signature,
    write_competition_fixture,
)
from tests.unit.live_context_h52_support import (  # noqa: E402
    AcceptedVerifier,
    CountingHandlers,
    _live_task,
    _policy,
    _runtime,
)


def _cross_domain_capabilities() -> tuple[
    tuple[CapabilityDescriptor, ...],
    dict[str, Observation],
]:
    observations: dict[str, Observation] = {}
    descriptors: list[CapabilityDescriptor] = []
    specs = (
        (
            "recon.dns.resolve",
            "recon",
            "dns_records",
            "ev-g51a-recon",
            "app.example.test resolves to authorized lab address",
        ),
        (
            "web.http.request",
            "web",
            "http_response",
            "ev-g51a-web",
            "https://app.example.test/login returns login form",
        ),
        (
            "osint.registry.lookup",
            "osint",
            "osint_entity",
            "ev-g51a-osint",
            "registry record matches the authorized organization",
        ),
    )
    for capability_id, domain, kind, evidence_id, summary in specs:
        descriptors.append(
            CapabilityDescriptor(
                capability_id=capability_id,
                domains=(domain,),
                description=f"G5.1A fixture capability for {domain}",
                input_schema={"target": {"type": "string", "required": True}},
                scope_type="network",
                requires_scope=True,
                effect_class=EffectClass.READ_ONLY,
                risk="low",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            )
        )
        artifact, evidence = evidence_bundle(
            evidence_id,
            kind=kind,
            target="https://app.example.test",
            summary=summary,
        )
        observations[capability_id] = Observation(
            observation_id=evidence.observation_id,
            run_id="placeholder",
            step=0,
            kind=kind,
            source_capability=capability_id,
            trust_level="capability",
            summary=summary,
            target=evidence.target,
            evidence_refs=(evidence,),
            artifact_refs=(artifact,) if artifact is not None else (),
            payload={},
        )
    return tuple(descriptors), observations


def _run_cross_domain_trace(
    tmp_path: Path,
    *,
    run_id: str,
    root_actions: list[AgentAction],
    child_models: Mapping[str, Any],
    verifier: RequiredEvidenceVerifier,
) -> tuple[RuntimeV3SQLiteStore, Any]:
    harness = default_runtime_v3_harness_registry()
    domain_agents = default_runtime_v3_domain_agents()
    descriptors, observations = _cross_domain_capabilities()
    task = harness.apply_task(
        TaskSpec(
            task_id=f"task-{run_id}",
            objective="Combine Recon, Web and OSINT evidence under one authorized objective.",
            task_type="recon",
            target="https://app.example.test",
            capability_ids=tuple(item.capability_id for item in descriptors),
        ),
        agent_role="main_agent",
        preset_id="assessment",
        target_context=TargetContext.LAB,
        continuity_mode=ContinuityMode.SINGLE_RUN,
    )
    registry = CapabilityRegistry(descriptors, {})
    for descriptor in descriptors:
        observation = observations[descriptor.capability_id]

        def handler(
            arguments: Mapping[str, Any],
            task: TaskSpec,
            provider: CapabilityProviderKind,
            *,
            fixture_observation: Observation = observation,
        ) -> Observation:
            del arguments, task, provider
            return fixture_observation.model_copy(deep=True)

        registry.register_handler(
            descriptor.capability_id,
            CapabilityProviderKind.PYTHON_RUNTIME,
            handler,
        )
    environment = ExecutionEnvironmentSpec(
        environment_id="g51a-lab",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
        supports_persistent_workspace=True,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=environment,
        policy=PolicyEngine(
            scope=ScopeEnvelope(("app.example.test",)),
            workspace=tmp_path,
        ),
        artifacts=ArtifactStore(tmp_path / f"{run_id}-artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    tools = ToolRuntimeAdapter(runtime)
    capabilities = registry.capabilities_for_task(task)
    store = RuntimeV3SQLiteStore(tmp_path / f"{run_id}.sqlite3")
    ledger = EvidenceLedger()
    root_model = MeteredQueueModel(root_actions)
    delegation = InProcessDelegationPort(
        model=root_model,
        tools=tools,
        capabilities=capabilities,
        domain_agents=domain_agents,
        harness_registry=harness,
        evidence_ledger=ledger,
        model_for_role=lambda role: child_models[role],
    )
    result = AgentKernel(
        model=root_model,
        tools=tools,
        capabilities=capabilities,
        verifier=verifier,
        evidence_ledger=ledger,
        event_store=store,
        delegation_port=delegation,
        context_builder=RuntimeV3ContextBuilder().with_role_catalog(
            domain_agents.role_catalog()
        ),
        max_steps=10,
    ).run(task, run_id=run_id)
    return store, result


def test_g51a_multi_agent_web_recon_osint_trace_replays_deterministically(tmp_path: Path) -> None:
    root_actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="reconnaissance_analyst",
            objective="Resolve the authorized host and collect DNS evidence.",
        ),
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="web_security_analyst",
            objective="Inspect the authorized login endpoint and bind HTTP evidence.",
        ),
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="osint_analyst",
            objective="Correlate the authorized organization with registry evidence.",
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="all domain evidence verified"),
    ]
    child_actions = {
        "reconnaissance_analyst": [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="recon.dns.resolve",
                arguments={"target": "app.example.test"},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="dns evidence ready"),
        ],
        "web_security_analyst": [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="web.http.request",
                    arguments={"target": "https://app.example.test/login"},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="http evidence ready"),
        ],
        "osint_analyst": [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="osint.registry.lookup",
                arguments={"target": "app.example.test"},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="osint evidence ready"),
        ],
    }
    signatures = []
    for suffix in ("replay-a", "replay-b"):
        child_models = {
            role: MeteredQueueModel(actions)
            for role, actions in child_actions.items()
        }
        store, result = _run_cross_domain_trace(
            tmp_path / suffix,
            run_id="run-g51a-web-recon-osint",
            root_actions=list(root_actions),
            child_models=child_models,
            verifier=RequiredEvidenceVerifier(
                ("ev-g51a-recon", "ev-g51a-web", "ev-g51a-osint")
            ),
        )
        view = RuntimeV3ViewModelProjector().project(
            "run-g51a-web-recon-osint", store
        )
        assert result.status is RunStatus.SUCCEEDED
        assert view.summary.terminal_reason is TerminationReason.OBJECTIVE_VERIFIED
        assert view.report.status == "final"
        assert {item.evidence_id for item in view.evidence} == {
            "ev-g51a-recon",
            "ev-g51a-web",
            "ev-g51a-osint",
        }
        assert {item.artifact_id for item in view.artifacts} == {
            "artifact-ev-g51a-recon",
            "artifact-ev-g51a-web",
            "artifact-ev-g51a-osint",
        }
        assert view.harness_metrics is not None
        assert view.harness_metrics.cache.steady_state_cache_hit_rate is not None
        assert view.harness_metrics.cache.steady_state_cache_hit_rate >= 0.9
        assert view.harness_metrics.context.missing_samples == 0
        assert view.harness_metrics.context.stable_prefix_changes == 0
        assert view.harness_metrics.memory.scope_violation_count == 0
        assert all(
            gate.status.value != "failed" for gate in view.harness_metrics.gates
        )
        signatures.append(
            trace_signature(run_id="run-g51a-web-recon-osint", store=store)
        )
        store.close()
    assert signatures[0] == signatures[1]
    assert set(signatures[0]["agent_roles"]) == {
        "reconnaissance_analyst",
        "web_security_analyst",
        "osint_analyst",
    }
    assert signatures[0]["delegation_statuses"] == [
        "completed",
        "completed",
        "completed",
    ]


def test_g51a_delegation_budget_fault_is_truthful(tmp_path: Path) -> None:
    root_actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="reconnaissance_analyst",
            objective="Collect DNS evidence within the delegated budget.",
        ),
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="web_security_analyst",
            objective="Collect HTTP evidence within the delegated budget.",
        ),
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="osint_analyst",
            objective="OSINT work intentionally exhausts its bounded budget.",
            max_steps=2,
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="request final verification"),
    ]
    child_models = {
        "reconnaissance_analyst": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="recon.dns.resolve",
                    arguments={"target": "app.example.test"},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="dns ready"),
            ]
        ),
        "web_security_analyst": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="web.http.request",
                    arguments={"target": "https://app.example.test/login"},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="web ready"),
            ]
        ),
        "osint_analyst": ExhaustedReflectModel(),
    }
    store, result = _run_cross_domain_trace(
        tmp_path,
        run_id="run-g51a-budget-fault",
        root_actions=root_actions,
        child_models=child_models,
        verifier=RequiredEvidenceVerifier(
            ("ev-g51a-recon", "ev-g51a-web", "ev-g51a-osint")
        ),
    )
    view = RuntimeV3ViewModelProjector().project("run-g51a-budget-fault", store)

    assert result.status is RunStatus.PAUSED
    assert result.reason is TerminationReason.VERIFICATION_PENDING
    assert view.summary.status is RunStatus.PAUSED
    assert "ev-g51a-osint" not in {item.evidence_id for item in view.evidence}
    osint_events = [
        event
        for event in store.events("run-g51a-budget-fault")
        if event.event_type.value == "observation.recorded"
        and (event.payload.get("observation") or {}).get("kind") == "delegation_result"
        and (event.payload.get("observation") or {}).get("payload", {}).get("delegation_role")
        == "osint_analyst"
    ]
    assert osint_events
    osint_payload = osint_events[-1].payload["observation"]["payload"]
    assert osint_payload["delegation_status"] == "partial"
    assert "budget_exhausted" in " ".join(osint_payload["unresolved_gaps"])
    assert view.report.status != "final"
    store.close()


def test_g51a_competition_crypto_reverse_web_trace_handles_rejected_feedback(
    tmp_path: Path,
) -> None:
    task_path = write_competition_fixture(tmp_path, run_id="g51a-competition")
    root_model = MeteredQueueModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="cryptography_analyst",
                objective="Analyze the cryptographic clue.",
            ),
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="reverse_engineer",
                objective="Inspect the binary clue.",
            ),
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="web_security_analyst",
                objective="Inspect the challenge web surface.",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{candidate-one}",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{official-accepted}",
            ),
        ]
    )
    child_models = {
        "cryptography_analyst": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="crypto clue narrows the answer",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="crypto ready"),
            ]
        ),
        "reverse_engineer": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="reverse clue confirms the flag shape",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="reverse ready"),
            ]
        ),
        "web_security_analyst": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="web clue rules out the decoy submission",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="web ready"),
            ]
        ),
    }
    evaluator = SequenceEvaluator(["rejected", "accepted"])

    def provider_builder(provider: Any, *, task: Any, secrets: Any, mcp_tools: Any) -> Any:
        del task, secrets, mcp_tools
        return delegation_bundle(
            provider,
            root_model=root_model,
            child_models=child_models,
            evaluator=evaluator,
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionHarness(manager).run(
            task_path,
            session_id="g51a-competition-session",
        )
        session = manager.get("g51a-competition-session")
    finally:
        manager.close()

    assert result.accepted is True
    assert result.answer == "FLAG{official-accepted}"
    assert result.status == "succeeded"
    assert result.terminal_reason == "evaluator_accepted"
    assert result.official_status == "accepted"
    assert result.evaluator_attempts == 2
    assert evaluator.calls == ["FLAG{candidate-one}", "FLAG{official-accepted}"]
    bundle = load_competition_bundle(Path(result.bundle_path))
    roles = {item.role for item in bundle.agent_instances}
    assert {
        "main_agent",
        "cryptography_analyst",
        "reverse_engineer",
        "web_security_analyst",
    } <= roles
    assert bundle.trace.report_status == "final"
    assert bundle.trace.model_calls >= 9
    assert bundle.trace.cached_prompt_tokens > 0
    assert bundle.projection_available is True
    assert "secret-g51a-bundle-marker" not in Path(result.bundle_path).read_text(
        encoding="utf-8"
    )
    assert (Path(session.isolation_root) / "state" / "memory.sqlite3").is_file()
    assert not Path(session.source_path).exists()
    store = RuntimeV3SQLiteStore(Path(bundle.database_path))
    view = RuntimeV3ViewModelProjector().project(result.run_id, store)
    assert view.harness_metrics is not None
    assert view.harness_metrics.cache.steady_state_cache_hit_rate is not None
    assert view.harness_metrics.cache.steady_state_cache_hit_rate >= 0.9
    assert view.harness_metrics.context.missing_samples == 0
    assert all(gate.status.value != "failed" for gate in view.harness_metrics.gates)
    store.close()


def test_g51a_competition_unknown_role_fault_is_isolated(tmp_path: Path) -> None:
    task_path = write_competition_fixture(tmp_path, run_id="g51a-competition-fault")
    root_model = MeteredQueueModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="unknown_g51a_role",
                objective="This role must be rejected without poisoning the Run.",
            ),
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="cryptography_analyst",
                objective="Produce the accepted answer after the blocked attempt.",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{recovered-after-blocked-role}",
            ),
        ]
    )
    child_models = {
        "cryptography_analyst": MeteredQueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="valid role recovered after blocked role",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="crypto ready"),
            ]
        )
    }
    evaluator = SequenceEvaluator(["accepted"])

    def provider_builder(provider: Any, *, task: Any, secrets: Any, mcp_tools: Any) -> Any:
        del task, secrets, mcp_tools
        return delegation_bundle(
            provider,
            root_model=root_model,
            child_models=child_models,
            evaluator=evaluator,
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionHarness(manager).run(
            task_path,
            session_id="g51a-competition-fault-session",
        )
    finally:
        manager.close()

    assert result.accepted is True
    assert result.status == "succeeded"
    assert result.terminal_reason == "evaluator_accepted"
    assert result.evaluator_attempts == 1
    assert evaluator.calls == ["FLAG{recovered-after-blocked-role}"]
    bundle = load_competition_bundle(Path(result.bundle_path))
    roles = {item.role for item in bundle.agent_instances}
    assert "cryptography_analyst" in roles
    assert "unknown_g51a_role" not in roles
    store = RuntimeV3SQLiteStore(Path(bundle.database_path))
    events = store.events(result.run_id)
    blocked = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and (event.payload.get("observation") or {}).get("kind")
        == "delegation_policy_blocked"
        and "unknown_g51a_role"
        in str((event.payload.get("observation") or {}).get("summary") or "")
    ]
    assert blocked
    store.close()


def test_g51a_live_assessment_trace_cleans_and_reads_back(tmp_path: Path) -> None:
    target = "https://app.example.test"
    policy = _policy(
        policy_id="g51a-live-policy",
        mutation=LiveMutationMode.AUTHORIZED,
        raw=LiveRawExecutionMode.BLOCKED,
    )
    handlers = CountingHandlers()
    runtime, _ = _runtime(tmp_path, auto_approve=True, handlers=handlers)
    task = _live_task(policy, target=target)
    model = MeteredQueueModel(
        [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.write",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="mutation complete"),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.rollback",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="cleanup readback verified"),
        ]
    )
    store = RuntimeV3SQLiteStore(tmp_path / "live-success.sqlite3")
    result = AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=10,
    ).run(task, run_id="run-g51a-live-assessment")
    events = store.events("run-g51a-live-assessment")
    event_types = {event.event_type for event in events}

    assert result.status is RunStatus.SUCCEEDED
    assert result.reason is TerminationReason.OBJECTIVE_VERIFIED
    assert handlers.calls == {
        "fixture.read": 2,
        "fixture.write": 1,
        "fixture.rollback": 1,
    }
    assert handlers.state == "baseline"
    assert RunEventType.APPROVAL_DECIDED in event_types
    assert {
        RunEventType.MUTATION_STARTED,
        RunEventType.MUTATION_READBACK,
        RunEventType.MUTATION_CLEANED,
    }.issubset(event_types)
    assert pending_mutation_ids(events) == set()
    store.close()


def test_g51a_live_cleanup_failure_blocks_success(tmp_path: Path) -> None:
    target = "https://app.example.test"
    policy = _policy(
        policy_id="g51a-live-cleanup-fault",
        mutation=LiveMutationMode.AUTHORIZED,
        raw=LiveRawExecutionMode.BLOCKED,
    )
    handlers = CountingHandlers()
    runtime, _ = _runtime(tmp_path, auto_approve=True, handlers=handlers)

    def failing_rollback(arguments: Mapping[str, Any], task: TaskSpec, provider: Any) -> dict[str, Any]:
        del arguments, task, provider
        return {
            "kind": "fixture_error",
            "status": "error",
            "summary": "rollback failed to restore baseline",
            "payload": {"state": "changed"},
        }

    runtime.registry.register_handler(
        "fixture.rollback",
        CapabilityProviderKind.PYTHON_RUNTIME,
        failing_rollback,
    )
    task = _live_task(policy, target=target)
    model = MeteredQueueModel(
        [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.write",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="mutation complete"),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.rollback",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="attempt early finish"),
        ]
    )
    store = RuntimeV3SQLiteStore(tmp_path / "live-cleanup-fault.sqlite3")
    result = AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=9,
    ).run(task, run_id="run-g51a-live-cleanup-fault")
    events = store.events("run-g51a-live-cleanup-fault")
    observations = [
        event.payload.get("observation") or {}
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
    ]

    assert result.status is not RunStatus.SUCCEEDED
    assert handlers.state == "changed"
    assert RunEventType.MUTATION_STARTED in {event.event_type for event in events}
    assert RunEventType.MUTATION_CLEANED not in {event.event_type for event in events}
    assert pending_mutation_ids(events) != set()
    assert any(item.get("kind") == "fixture_error" for item in observations)
    assert any(item.get("kind") == "cleanup_required" for item in observations)
    store.close()
