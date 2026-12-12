#!/usr/bin/env python3
"""Replay deterministic post-R164 contracts without target or model calls."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import subprocess
import sys
import tempfile
import yaml
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "scripts"))


def _git_value(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _source_identity() -> tuple[str, bool]:
    commit = _git_value("rev-parse", "HEAD")
    if commit:
        return commit, bool(_git_value("status", "--porcelain"))
    manifest_path = ROOT / "NETSEC_PACKAGE_MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return "", True
    source = manifest.get("source") if isinstance(manifest, dict) else {}
    source = source if isinstance(source, dict) else {}
    return str(source.get("commit") or "").strip(), bool(
        source.get("working_tree_dirty", True)
    )

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    FINISH,
    HostTargetLoopRunner,
    HostTargetLoopState,
    _compact_durable_tool_result,
    _tool_transcript_messages,
    _execution_observation_control,
    _append_mandatory_proof_checkpoint,
    _claim_finalization_deadline_blocks_tools,
    _mandatory_proof_rows,
    _grant_claim_finalization_tail,
    _mandatory_proof_deadline_blocks_turn,
    _proof_tail_turn_allowance,
    _record_claim_revision_requirement,
    _record_evidence_opportunities,
    _record_mandatory_proof_deadline_rejection,
    _record_typed_evidence_facts,
    _record_durable_mutation_outcome,
    _record_proof_deliveries,
    _record_oracle_checks,
    _merge_observed_surface,
    _merge_discovered_endpoints,
    _record_browser_no_effect_attempts,
    _merge_successful_login_coverage,
    _synchronize_coverage_guidance,
    _derived_probe_surfaces_from_evidence,
    _claim_repair_safe_draft,
    _apply_repeated_claim_safe_draft,
    _settlement_safe_claim_drafts,
    _record_claim_contract_failures,
    _contract_repair_correction,
    _OBJECTIVE_CONTRACT_MEMORY_EXAMPLE,
    _synchronize_target_review_obligation,
    _ensure_claim_obligation,
    claim_ready_ids,
    exploration_frontier,
    open_evidence_opportunities,
    reconcile_durable_mutation_cleanup,
    settlement_reading,
    validate_agent_decision_turn,
    objective_contract_outcome,
)
from netsec_agent_framework.domain_ledger import (  # noqa: E402
    _resource_finding_subject,
    build_canonical_domain_ledger,
    canonical_evidence_opportunities,
)
from netsec_agent_framework.host_target_adapters import HostToolGatewayAdapter  # noqa: E402
from netsec_agent_framework.host_target_context import (  # noqa: E402
    HostTargetPromptAssembler,
    _bounded_turn_context,
    _current_turn_context,
    _provider_history_projection,
)
from netsec_agent_framework.runtime_v3.approvals import (  # noqa: E402
    InMemoryApprovalGate,
)
from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    CapabilityPack,
    CapabilityPackRegistry,
    CapabilityRegistry,
    EvidenceLedger,
    PlaywrightBrowserDriver,
    RuntimeV3SQLiteStore,
    build_domain_pack_registry,
)
from netsec_agent_framework.runtime_v3.capabilities import resolve_effect_class  # noqa: E402
from netsec_control_plane.runtime_v3_tool_bridge import ReviewedToolBridge  # noqa: E402
from netsec_control_plane.runtime_v3_verification import (  # noqa: E402
    ModelBackedOutcomeVerifier,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    EvidenceRef,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    JudgeDecision,
    Observation,
    RunEventType,
    TaskSpec,
)
from agent.core.models import ToolOutput, ToolSpec  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_agent_framework.tool_gateway import (  # noqa: E402
    ToolGatewayResult,
    durable_mutation_signal,
)
from netsec_control_plane import agent_worker_runner  # noqa: E402
from netsec_control_plane.class_vocabulary import class_alias  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskLease,
)
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.execution_authority import AgentExecutionAuthority  # noqa: E402
from netsec_control_plane.host_target_state_contract import (  # noqa: E402
    validate_host_target_state_transition,
)
from netsec_control_plane.host_target_worker import (  # noqa: E402
    _HOST_TARGET_TOOL_CONTRACT_HINTS,
    _canonical_provider_result,
    _decision_from_provider_result,
    _judge_messages,
    _parse_leading_balanced_decision_object,
    _parse_truncated_decision_object,
    _record_judge_conversation_turn,
    _provider_response_diagnostics,
)
from netsec_control_plane.runner_tool_mixins import (  # noqa: E402
    _canonicalize_form_body_field_names,
    _normalize_query_parameter_map,
    _state_change_snapshot_identity,
)
from netsec_control_plane.resource_reader import (  # noqa: E402
    ResourceReferenceIndex,
    _resolve_resource_path,
)
from agent.integrations.mcp import _mcp_resource_path  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import ContractViolation  # noqa: E402
from netsec_control_plane import app as app_module  # noqa: E402
from agent_acceptance_scorecard import _profile_thresholds  # noqa: E402


def _scenario(name: str, check: Callable[[], None]) -> dict[str, Any]:
    try:
        check()
    except Exception as exc:  # noqa: BLE001 - replay must report every failure
        return {
            "name": name,
            "status": "failed",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
    return {"name": name, "status": "passed", "error_type": "", "error": ""}


def replay() -> dict[str, Any]:
    scenarios: list[dict[str, Any]] = []

    def scalar_query() -> None:
        assert _normalize_query_parameter_map(
            {"username": "admin", "password": ["password"], "Login": ""}
        ) == {
            "username": ["admin"],
            "password": ["password"],
            "Login": [""],
        }

    scenarios.append(_scenario("scalar_query_parameters", scalar_query))

    def proof_tail() -> None:
        surfaces = [
            {"endpoint": f"http://target.test/mechanism/{index}"}
            for index in range(5)
        ]
        assert _proof_tail_turn_allowance(surfaces) == 10
        assert _proof_tail_turn_allowance(
            [
                {"endpoint": f"http://target.test/mechanism/{index}"}
                for index in range(12)
            ]
        ) == 12

    scenarios.append(_scenario("proof_tail_scaling", proof_tail))

    def transient_post() -> None:
        signal = durable_mutation_signal(
            "browser_verify",
            {
                "url": "http://target.test/csp",
                "script": {
                    "actions": [
                        {"kind": "fill", "selector": "input[name=include]", "value": "jsonp"},
                        {"kind": "click", "selector": "input[type=submit]"},
                        {"kind": "expect", "script": "document.title === 'marker'"},
                    ]
                },
            },
        )
        assert signal == ""
        assert "transient POST form" in _HOST_TARGET_TOOL_CONTRACT_HINTS[
            "browser_verify"
        ]

    scenarios.append(_scenario("transient_post_contract", transient_post))

    def observation_freshness() -> None:
        call = {
            "call_id": "call-refresh",
            "tool_id": "curl_http_probe",
            "arguments": {
                "url": "http://target.test/oracle",
                "method": "GET",
                "fresh_observation": True,
                "reuse_policy": "refresh",
            },
        }
        result = {
            "call_id": "call-refresh",
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": call["arguments"],
            "turn_index": 9,
        }
        result["observation_control"] = _execution_observation_control(result, call)
        result["intentional_refresh"] = True
        compact = _compact_durable_tool_result(result)
        assert compact["observation_control"]["fresh_observation"] is True
        assert compact["observation_control"]["reuse_policy"] == "refresh"
        assert compact["intentional_refresh"] is True

    scenarios.append(_scenario("observation_freshness_compaction", observation_freshness))

    def truncated_decision() -> None:
        recovered = _parse_truncated_decision_object(
            '{"decision":"finish","phase_label":"close","reason":"complete"'
        )
        assert recovered.get("decision") == "finish"

    scenarios.append(_scenario("truncated_decision_recovery", truncated_decision))

    def trailing_decision_noise() -> None:
        recovered = _parse_leading_balanced_decision_object(
            '{"decision":"record_state","reason":"complete"}\n'
            '{"compat":"trailing provider metadata"}'
        )
        assert recovered.get("decision") == "record_state"
        assert _parse_leading_balanced_decision_object(
            'prose {"decision":"finish"}'
        ) == {}

    scenarios.append(_scenario("leading_decision_object_recovery", trailing_decision_noise))

    def terminal_state_guard() -> None:
        validate_host_target_state_transition(
            {
                "engagement_id": "eng",
                "host_run_id": "run",
                "target": "http://target.test/",
                "turn_index": 4,
                "terminal_status": "",
                "evidence_refs": ["ev-1"],
                "obligations": {"obligation:1": {"status": "accepted"}},
            },
            {
                "engagement_id": "eng",
                "host_run_id": "run",
                "target": "http://target.test/",
                "turn_index": 5,
                "terminal_status": "",
                "evidence_refs": ["ev-1", "ev-2"],
                "obligations": {"obligation:1": {"status": "accepted"}},
            },
        )
        try:
            validate_host_target_state_transition(
                {
                    "engagement_id": "eng",
                    "host_run_id": "run",
                    "target": "http://target.test/",
                    "turn_index": 5,
                    "terminal_status": "finished",
                },
                {
                    "engagement_id": "eng",
                    "host_run_id": "run",
                    "target": "http://target.test/",
                    "turn_index": 6,
                    "terminal_status": "finished",
                },
            )
        except ContractViolation:
            return
        raise AssertionError("terminal state rewrite was accepted")

    scenarios.append(_scenario("terminal_state_persistence_guard", terminal_state_guard))

    def terminal_obligation_dedup_immutability() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r168-replay",
            host_run_id="run-r168-replay",
            target="http://target.test/",
            obligations={
                "obligation:accepted-config": {
                    "id": "obligation:accepted-config",
                    "claim_class": "info_disclosure",
                    "claim_kind": "finding",
                    "claim": "The config directory is listable.",
                    "target": "http://target.test/config",
                    "method": "GET",
                    "status": "accepted",
                    "evidence_refs": ["ev-listing"],
                },
                "obligation:refuted-backup": {
                    "id": "obligation:refuted-backup",
                    "claim_class": "info_disclosure",
                    "claim_kind": "finding",
                    "claim": "The backup file exposes source credentials.",
                    "target": "http://target.test/config/config.inc.php.bak",
                    "method": "GET",
                    "status": "refuted",
                    "evidence_refs": ["ev-backup"],
                    "reason": "The response was a generic error page.",
                },
            },
            evidence_facts=[
                {
                    "kind": "content_readback",
                    "target": "http://target.test/config/config.inc.php.bak",
                    "method": "GET",
                    "summary": "The backup response did not contain source credentials.",
                    "evidence_refs": ["ev-backup"],
                }
            ],
        )
        updated, _condition = validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:refuted-backup",
                        "claim_class": "info_disclosure",
                        "claim": "The backup file exposes source credentials.",
                        "target": "http://target.test/config/config.inc.php.bak",
                        "method": "GET",
                        "evidence_refs": ["ev-backup"],
                        "report_fields": {
                            "title": "Backup source disclosure",
                            "description": "A backup source file may expose credentials.",
                            "risk_level": "medium",
                            "impact": "Potential configuration disclosure.",
                            "poc": "GET the cited backup artifact and compare the response.",
                            "remediation": "Remove backup files from the web root.",
                        },
                    }
                ],
            },
        )
        assert updated.obligations["obligation:refuted-backup"]["status"] == "refuted"

    scenarios.append(
        _scenario(
            "terminal_obligation_dedup_immutability",
            terminal_obligation_dedup_immutability,
        )
    )

    def terminal_claim_revision_immutability() -> None:
        source = {
            "id": "obligation:source-config",
            "claim_class": "info_disclosure",
            "claim_kind": "finding",
            "claim": "The backup file exposes database credentials.",
            "target": "http://target.test/config/config.inc.php.bak",
            "method": "GET",
            "status": "refuted",
            "evidence_refs": ["ev-backup"],
        }
        state = HostTargetLoopState(
            engagement_id="eng-r168-revision",
            host_run_id="run-r168-revision",
            target="http://target.test/",
            obligations={source["id"]: source},
        )
        verdict = {
            "supported_core": "The configured database host is localhost.",
            "missing": ["No database credentials were recovered."],
            "evidence_refs": ["ev-backup"],
        }
        _record_claim_revision_requirement(
            state,
            source,
            status="refuted",
            verdict=verdict,
        )
        revision = next(
            row
            for row in state.obligations.values()
            if row.get("revision_required") is True
        )
        revision_id = str(revision["id"])
        state.obligations[revision_id] = {
            **state.obligations[revision_id],
            "status": "testing",
            "retry_open": False,
        }
        _record_claim_revision_requirement(
            state,
            {**source, "source_obligation_id": source["id"]},
            status="accepted",
            verdict={
                "supported_core": "The backup file contains the configured database host.",
                "evidence_refs": ["ev-backup"],
            },
        )
        assert state.obligations[source["id"]]["status"] == "refuted"
        assert state.obligations[revision_id]["status"] == "not_attempted"

    scenarios.append(
        _scenario(
            "terminal_claim_revision_immutability",
            terminal_claim_revision_immutability,
        )
    )

    def recovered_failed_host_run_terminalization() -> None:
        finalized: list[tuple[str, str]] = []

        class RecoveryClient:
            def get_json(self, path: str) -> dict[str, Any]:
                assert path.endswith("/tool-loop?limit=50")
                return {
                    "turns": [
                        {
                            "turn_index": 5,
                            "status": "failed",
                            "summary": "Persistent Host target loop failed: invariant violation",
                            "metadata": {"worker_lease_id": "lease-current"},
                        }
                    ]
                }

        original_finalizer = agent_worker_runner._finalize_host_target_after_worker_failure
        try:
            agent_worker_runner._finalize_host_target_after_worker_failure = (
                lambda _client, _config, *, task, reason: finalized.append(
                    (str(task.get("host_run_id") or ""), reason)
                )
            )
            recovered = agent_worker_runner._recover_committed_task_result(
                RecoveryClient(),
                SimpleNamespace(
                    actor_id="worker",
                    engagement_id="eng-r168-recovery",
                    execute_tools=True,
                    dry_run_llm=False,
                    recorded_llm_path="",
                ),
                task={
                    "task_id": "run-agent",
                    "host_run_id": "host-failure",
                    "metadata": {"host_target_loop": True},
                    "lease": {"lease_id": "lease-current"},
                },
                exc=RuntimeError("HTTP response was lost after turn commit"),
            )
        finally:
            agent_worker_runner._finalize_host_target_after_worker_failure = original_finalizer

        assert recovered is not None
        assert recovered.status == "failed"
        assert finalized == [
            (
                "host-failure",
                "Persistent Host target loop failed: invariant violation",
            )
        ]

    scenarios.append(
        _scenario(
            "recovered_failed_host_run_terminalization",
            recovered_failed_host_run_terminalization,
        )
    )

    def persisted_naive_lease_heartbeat() -> None:
        @contextmanager
        def claim_lock(_engagement_id: str):
            yield

        store = InMemoryControlPlaneStore()
        engagement = store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-r169-naive-heartbeat",
                root_domains=("example.test",),
            )
        )
        now = datetime.now(timezone.utc)
        lease = AgentRuntimeTaskLease(
            lease_id="lease-r169-naive",
            task_id="task-r169-naive",
            worker_id="worker",
            holder_id="worker",
            status="active",
            acquired_at=(now - timedelta(seconds=60)).replace(tzinfo=None),
            heartbeat_at=(now - timedelta(seconds=30)).replace(tzinfo=None),
            expires_at=(now + timedelta(seconds=1800)).replace(tzinfo=None),
            heartbeat_count=1,
        )
        task = AgentRuntimeTask(
            task_id=lease.task_id,
            engagement_id=engagement.engagement_id,
            agent_role="host_pentest",
            title="Host target Agent",
            objective="Heartbeat replay",
            status="running",
            phase="host_pentest_running",
            worker_kind="host_pentest",
            host_run_id="run-r169-naive",
            lease=lease,
        )
        snapshot = AgentRuntimeSnapshot(
            engagement_id=engagement.engagement_id,
            current_phase="host_pentest_running",
            current_task_id=task.task_id,
            tasks=(task,),
            context_window=AgentRuntimeContextWindow(strategy="test"),
        )
        store.persist_runtime_lease(engagement.engagement_id, task.task_id, lease)
        authority = AgentExecutionAuthority(
            store=store,
            snapshot_provider=lambda _engagement_id, **_kwargs: snapshot,
            claim_lock=claim_lock,
            record_claim_miss=lambda *_args, **_kwargs: None,
            claimed_task_with_coverage_guidance=lambda _store, _engagement_id, row: row,
        )

        heartbeat = authority.heartbeat(
            engagement.engagement_id,
            task.task_id,
            AgentRuntimeTaskHeartbeatRequest(
                lease_id=lease.lease_id,
                holder_id=lease.holder_id,
                actor_id="worker",
            ),
        )

        assert heartbeat.task.lease is not None
        assert heartbeat.task.lease.heartbeat_count == 2

    scenarios.append(
        _scenario(
            "persisted_naive_lease_heartbeat",
            persisted_naive_lease_heartbeat,
        )
    )

    def single_terminal_decision_checkpoint() -> None:
        checkpoints: list[tuple[str, str]] = []
        runner = HostTargetLoopRunner(
            model_turn=lambda _state: {"decision": "finish"},
            execute_tools=lambda _calls, _state: (),
            verify_claims=lambda _claims, _state: (),
            max_turns=2,
            max_settlement_turns=4,
            checkpoint=lambda state, node_id: checkpoints.append(
                (node_id, state.terminal_status)
            ),
        )
        state = HostTargetLoopState(
            engagement_id="eng-r169-terminal",
            host_run_id="run-r169-terminal",
            target="http://target.test/",
            turn_index=2,
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "claim_class": "xss",
                    "target": "http://target.test/xss",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 4,
                "settlement_model_partial_finish": True,
                "coverage_disposition": "partial_after_model_finish",
            },
        )

        payload = runner._finish_node(state)

        assert payload["terminal_status"] == "finished"
        assert checkpoints[-1] == ("finish", "finished")
        assert payload["budget"]["completion_mode"] == "truthful_partial_finish"
        assert payload["budget"][
            "settlement_unsubmitted_claim_ready_obligation_ids"
        ] == ["obligation:open"]

    scenarios.append(
        _scenario(
            "single_terminal_decision_checkpoint",
            single_terminal_decision_checkpoint,
        )
    )

    def r184_settlement_expiry_truthful_partial() -> None:
        units = [
            {
                "endpoint": f"http://target.test/r184/{index}",
                "method": "GET",
                "location": "query",
                "name": f"field{index}",
            }
            for index in range(24)
        ]
        runner = HostTargetLoopRunner(
            model_turn=lambda _state: {},
            execute_tools=lambda _calls, _state: (),
            verify_claims=lambda _claims, _state: (),
            max_turns=144,
            max_settlement_turns=16,
        )
        state = HostTargetLoopState(
            engagement_id="eng-r184-terminal",
            host_run_id="run-r184-terminal",
            target="http://target.test/",
            turn_index=160,
            obligations={
                "obligation:r184-ready": {
                    "id": "obligation:r184-ready",
                    "claim_class": "xss",
                    "target": units[0]["endpoint"],
                    "status": "ready_for_claim",
                    "evidence_refs": ["ev-r184-ready"],
                }
            },
            input_points=units,
            budget={
                "max_turns": 144,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 144,
                "max_settlement_turns": 16,
            },
        )

        payload = runner._budget_node(state)

        assert payload["terminal_status"] == "finished"
        assert payload["budget"]["completion_mode"] == "truthful_partial_finish"
        assert "exhausted_reason" not in payload["budget"]
        assert payload["budget"][
            "settlement_unsubmitted_claim_ready_obligation_ids"
        ] == ["obligation:r184-ready"]

    scenarios.append(
        _scenario(
            "r184_settlement_expiry_truthful_partial",
            r184_settlement_expiry_truthful_partial,
        )
    )

    def coverage_dispositions() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-replay",
            host_run_id="run-replay",
            target="http://target.test/",
            turn_index=3,
            visited_endpoints=["http://target.test/item"],
            surface_review_records=[
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "reason": "static resource",
                    "basis": ["ev-static"],
                    "turn_index": 2,
                }
            ],
            durable_mutations=[
                {
                    "mutation_id": "mutation-replay",
                    "cleanup_status": "verified",
                    "cleanup_basis": "change_readback_rollback_verified",
                    "endpoints": ["http://target.test/item"],
                    "turn_index": 3,
                }
            ],
        )
        ledger = build_canonical_domain_ledger(state)
        statuses = {(row.kind, row.status) for row in ledger.coverage_dispositions}
        assert ("surface_review", "not_applicable") in statuses
        assert ("endpoint_visit", "observed") in statuses
        assert ("mutation", "restored") in statuses
        assert ledger.summary()["coverage_disposition_count"] == len(
            ledger.coverage_dispositions
        )

    scenarios.append(_scenario("coverage_disposition_history", coverage_dispositions))

    def context_chunk_projection() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-context-replay",
            host_run_id="run-context-replay",
            target="http://target.test/",
            turn_index=300,
            transcript=[
                {
                    "role": "user",
                    "content": json.dumps(
                        {"kind": "historical_observation", "summary": "x" * 1800}
                    ),
                }
                for _ in range(300)
            ],
        )
        prompt = HostTargetPromptAssembler()(state)
        metrics = prompt.segment_metrics
        assert metrics["history_projection_chunk_count"] >= 8
        assert metrics["history_projection_compacted_messages"] >= 256
        assert metrics["history_projection_saved_chars"] > 0
        assert metrics["prompt_chars"] < 200_000

    scenarios.append(_scenario("context_chunk_projection", context_chunk_projection))

    def append_only_context_until_ceiling() -> None:
        def state_with_messages(count: int) -> HostTargetLoopState:
            return HostTargetLoopState(
                engagement_id="eng-context-append-only",
                host_run_id="run-context-append-only",
                target="http://target.test/",
                turn_index=count,
                budget={"max_context_tokens": 900_000},
                transcript=[
                    {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "decision": "record_state",
                                "phase_label": "validate",
                                "reason": f"append-only observation {index}",
                            }
                        ),
                    }
                    for index in range(count)
                ],
            )

        assembler = HostTargetPromptAssembler()
        before = assembler(state_with_messages(56))
        after = assembler(state_with_messages(57))
        assert before.segment_metrics["history_projection_chunk_count"] == 0
        assert after.segment_metrics["history_projection_chunk_count"] == 0
        assert (
            after.messages[:-1][: len(before.messages) - 1]
            == before.messages[:-1]
        )

    scenarios.append(
        _scenario(
            "append_only_context_until_ceiling",
            append_only_context_until_ceiling,
        )
    )

    def artifact_uri_separator_normalization() -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = (
                root
                / "artifacts"
                / "runs"
                / "aw-host_pentest-123"
                / "evidence"
                / "proof.txt"
            )
            artifact.parent.mkdir(parents=True)
            artifact.write_text("proof", encoding="utf-8")
            resolved = _mcp_resource_path(
                "netsec://artifacts/artifacts/runs/"
                "aw-host-pentest-123/evidence/proof.txt",
                output_root=root,
            )
        assert resolved == artifact.resolve()

    scenarios.append(
        _scenario(
            "artifact_uri_separator_normalization",
            artifact_uri_separator_normalization,
        )
    )

    def artifact_alias_ambiguity_requires_one_existing_file() -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical_uri = (
                "artifacts/runs/aw-host_pentest-r184/evidence/"
                "000136.20261203T112151855332Z.curl_http_probe.stdout.txt"
            )
            alias_uri = canonical_uri.replace(
                "aw-host_pentest",
                "aw-host-pentest",
            )
            canonical = root / canonical_uri
            canonical.parent.mkdir(parents=True)
            canonical.write_text("proof", encoding="utf-8")

            path, resolved_uri, warnings = _resolve_resource_path(
                alias_uri,
                index=ResourceReferenceIndex(
                    referenced_uris={canonical_uri, alias_uri}
                ),
                workspace_root=root,
            )

        assert path == canonical.resolve()
        assert resolved_uri == str(canonical.resolve())
        assert warnings == []

    scenarios.append(
        _scenario(
            "artifact_alias_ambiguity_requires_one_existing_file",
            artifact_alias_ambiguity_requires_one_existing_file,
        )
    )

    def rotating_token_restoration_identity() -> None:
        baseline = {
            "status": 200,
            "body": "<input name='user_token' value='baseline-token'>",
        }
        readback = {
            "status": 200,
            "body": "<input name='user_token' value='rotated-token'>",
        }
        assert _state_change_snapshot_identity(
            baseline
        ) == _state_change_snapshot_identity(readback)

    scenarios.append(
        _scenario(
            "rotating_token_restoration_identity",
            rotating_token_restoration_identity,
        )
    )

    def refuted_overclaim_preserves_narrow_opportunity() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r169-refuted-opportunity",
            host_run_id="run-r169-refuted-opportunity",
            target="http://target.test/",
            evidence_opportunities=[
                {
                    "opportunity_id": "opp-upload",
                    "target": "http://target.test/upload",
                    "method": "POST",
                    "parameter": "uploaded",
                    "fact_kinds": [
                        "upload_acceptance",
                        "upload_readback",
                        "upload_cleanup_verified",
                    ],
                    "evidence_refs": ["ev-upload"],
                    "suggested_claim_classes": ["file_upload"],
                }
            ],
            obligations={
                "obligation:overclaim": {
                    "id": "obligation:overclaim",
                    "claim_class": "file_upload",
                    "target": "http://target.test/upload",
                    "parameter": "uploaded",
                    "status": "refuted",
                    "source_opportunity_id": "opp-upload",
                    "evidence_refs": ["ev-upload"],
                }
            },
        )
        ledger = build_canonical_domain_ledger(state)
        assert any(debt.kind == "evidence_triage" for debt in ledger.coverage_debt)

    scenarios.append(
        _scenario(
            "refuted_overclaim_preserves_narrow_opportunity",
            refuted_overclaim_preserves_narrow_opportunity,
        )
    )

    def critical_mandatory_proof_deadline() -> None:
        required = "http://target.test/account/password"
        unknown_target = "http://target.test/unknown-mechanism"
        state = HostTargetLoopState(
            engagement_id="eng-r170-proof-deadline",
            host_run_id="run-r170-proof-deadline",
            target="http://target.test/",
            turn_index=90,
            budget={
                "max_turns": 96,
                "mandatory_proof_deadline_phase": "critical",
                "mandatory_proof_required_surfaces": [required],
                "mandatory_proof_required_details": [{"endpoint": required}],
            },
            pending_tool_calls=[
                {
                    "call_id": "call-unrelated",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/unrelated"},
                }
            ],
        )
        state.loop_condition = "execute_tools"
        assert _mandatory_proof_deadline_blocks_turn(state) is True
        _record_mandatory_proof_deadline_rejection(state)
        assert state.budget["mandatory_proof_deadline_rejection_count"] == 1
        state.pending_tool_calls = [
            {
                "call_id": "call-unknown",
                "tool_id": "curl_http_probe",
                "arguments": {"url": unknown_target},
            }
        ]
        state.hypotheses = [
            {
                "id": "hyp:unknown",
                "claim": "Novel target-specific trust-boundary flaw",
                "claim_class": "custom_mechanism",
                "target": unknown_target,
                "status": "testing",
                "last_updated_turn_index": state.turn_index,
            }
        ]
        assert _mandatory_proof_deadline_blocks_turn(state) is False

        cache_state = HostTargetLoopState(
            engagement_id="eng-r170-proof-cache-signature",
            host_run_id="run-r170-proof-cache-signature",
            target="http://target.test/",
            turn_index=72,
            budget={"max_turns": 96},
        )
        rows = [
            {
                "endpoint": required,
                "mechanism_class": "csrf",
                "reasons": ["state_transaction_proof_required"],
            }
        ]
        _append_mandatory_proof_checkpoint(cache_state, rows)
        cache_state.turn_index = 73
        _append_mandatory_proof_checkpoint(cache_state, rows)
        checkpoints = [
            row
            for row in cache_state.transcript
            if row.get("role") == "user"
            and "mandatory_proof_checkpoint" in str(row.get("content") or "")
        ]
        assert len(checkpoints) == 1

    scenarios.append(
        _scenario(
            "critical_mandatory_proof_deadline",
            critical_mandatory_proof_deadline,
        )
    )

    def judge_append_only_conversation() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r170-judge-cache",
            host_run_id="run-r170-judge-cache",
            target="http://target.test/",
        )
        first = _judge_messages(
            ({"obligation_id": "obligation:one", "evidence_refs": ["ev-1"]},),
            state,
        )
        _record_judge_conversation_turn(
            state,
            first,
            '{"verdicts":[{"obligation_id":"obligation:one","status":"accepted"}]}',
        )
        second = _judge_messages(
            ({"obligation_id": "obligation:two", "evidence_refs": ["ev-2"]},),
            state,
        )
        assert second[: len(first)] == first
        assert second[len(first)]["role"] == "assistant"

    scenarios.append(
        _scenario(
            "judge_append_only_conversation",
            judge_append_only_conversation,
        )
    )

    def upload_parent_directory_fact() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r170-upload-parent",
            host_run_id="run-r170-upload-parent",
            target="http://target.test/",
            evidence_index={
                "ev-upload-parent": {
                    "artifact_uri": "artifacts/upload-parent.json",
                    "agent_read": True,
                }
            },
        )
        result = {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "evidence_refs": ["ev-upload-parent"],
            "request_arguments": {
                "change": {
                    "url": "http://target.test/upload",
                    "method": "POST",
                    "multipart_file": {"filename": "probe.php"},
                },
                "post_change_readback": {
                    "url": "http://target.test/uploads/probe.php",
                    "method": "GET",
                    "assert_contains": ["marker"],
                },
            },
            "payload": {
                "change_verified": True,
                "post_change_readback_verified": True,
                "typed_evidence_facts": [
                    {
                        "kind": "upload_parent_directory_observation",
                        "target": "http://target.test/uploads/",
                        "method": "GET",
                        "summary": "The parent-directory response awaits model classification.",
                    }
                ],
            },
        }
        _record_typed_evidence_facts(state, [result])
        _record_evidence_opportunities(state, [result])
        assert any(
            row["kind"] == "upload_parent_directory_observation"
            for row in state.evidence_facts
        )
        assert any(
            row.get("suggested_claim_classes", []) == []
            for row in state.evidence_opportunities
        )

    scenarios.append(
        _scenario(
            "upload_parent_directory_fact",
            upload_parent_directory_fact,
        )
    )

    def report_stage1_projection_is_maintenance() -> None:
        assert app_module._is_report_maintenance_event(
            SimpleNamespace(event_type="stage1.summary", payload={})
        )
        assert not app_module._is_report_maintenance_event(
            SimpleNamespace(event_type="host_run.completed", payload={})
        )

    scenarios.append(
        _scenario(
            "report_stage1_projection_is_maintenance",
            report_stage1_projection_is_maintenance,
        )
    )

    def cross_turn_duplicate_filter() -> None:
        base = "http" + "://target.test"
        old = {"url": base + "/old", "method": "GET"}
        state = HostTargetLoopState(
            engagement_id="eng-r171-duplicate",
            host_run_id="run-r171-duplicate",
            target=base + "/",
            recent_results=[{"tool_id": "curl_http_probe", "status": "success", "turn_index": 2, "request_arguments": old}],
        )
        updated, condition = validate_agent_decision_turn(
            state,
            {"decision": "execute_tools", "tool_calls": [
                {"call_id": "old", "tool_id": "curl_http_probe", "arguments": old},
                {"call_id": "new", "tool_id": "curl_http_probe", "arguments": {"url": base + "/new", "method": "GET"}},
            ]},
        )
        assert condition == "execute_tools"
        assert [row["call_id"] for row in updated.pending_tool_calls] == ["new"]
        assert updated.budget["cross_turn_duplicate_action_suppressed_count"] == 1

    scenarios.append(_scenario("cross_turn_duplicate_filter", cross_turn_duplicate_filter))

    def claim_finalization_deadline() -> None:
        base = "http" + "://target.test"
        state = HostTargetLoopState(
            engagement_id="eng-r171-claim-tail",
            host_run_id="run-r171-claim-tail",
            target=base + "/",
            turn_index=5,
            budget={"max_turns": 6, "effective_turn_limit": 6},
            obligations={"obligation:csp": {"id": "obligation:csp", "claim_kind": "finding", "claim_class": "xss", "target": base + "/csp", "status": "ready_for_claim", "evidence_refs": ["ev-csp"]}},
        )
        assert _claim_finalization_deadline_blocks_tools(state, effective_turn_limit=6)
        assert _grant_claim_finalization_tail(state)
        assert state.budget["effective_turn_limit"] == 9

    scenarios.append(_scenario("claim_finalization_deadline", claim_finalization_deadline))

    def claim_finalization_tail_is_boundary_scoped() -> None:
        base = "http" + "://target.test"
        state = HostTargetLoopState(
            engagement_id="eng-r171-tail-boundary",
            host_run_id="run-r171-tail-boundary",
            target=base + "/",
            turn_index=20,
            budget={"max_turns": 96, "effective_turn_limit": 96},
            obligations={
                "obligation:early": {
                    "id": "obligation:early",
                    "claim_kind": "finding",
                    "claim_class": "xss",
                    "target": base + "/early",
                    "status": "ready_for_claim",
                    "evidence_refs": ["ev-early"],
                }
            },
        )
        assert not _grant_claim_finalization_tail(state)
        assert "claim_finalization_tail_used" not in state.budget

    scenarios.append(
        _scenario(
            "claim_finalization_tail_is_boundary_scoped",
            claim_finalization_tail_is_boundary_scoped,
        )
    )

    def claim_projection_transport_reconciliation() -> None:
        target = "http" + "://target.test/csp"
        state = HostTargetLoopState(
            engagement_id="eng-r171-claim-transport",
            host_run_id="run-r171-claim-transport",
            target=target,
            input_points=[
                {
                    "endpoint": target,
                    "method": "POST",
                    "location": "body_form",
                    "name": "include",
                }
            ],
            evidence_facts=[
                {
                    "kind": "browser_execution",
                    "target": target,
                    "method": "GET",
                    "evidence_refs": ["ev-get-navigation"],
                }
            ],
            evidence_opportunities=[
                {
                    "opportunity_id": "csp-get-observation",
                    "target": target,
                    "method": "GET",
                    "parameter": "",
                    "fact_kinds": ["browser_execution"],
                    "evidence_ref_fact_kinds": {
                        "ev-get-navigation": ["browser_execution"]
                    },
                    "evidence_refs": ["ev-get-navigation"],
                    "suggested_claim_classes": ["xss"],
                }
            ],
        )
        opportunity = next(
            row
            for row in open_evidence_opportunities(state, limit=None)
            if row["opportunity_id"] == "csp-get-observation"
        )
        assert claim_ready_ids(state) == ([], [])
        assert opportunity["claim_ready"] is False
        assert opportunity["proof_plans"][0]["claim_transport"] == {
            "target": target,
            "method": "POST",
            "parameter": "include",
        }

    scenarios.append(
        _scenario(
            "claim_projection_transport_reconciliation",
            claim_projection_transport_reconciliation,
        )
    )

    def acceptance_floor_single_source() -> None:
        assert _profile_thresholds("dvwa")["min_confirmed_findings"] == 20

    def provider_response_boundary_is_one_shot() -> None:
        fixture = ROOT / "docs" / "history" / "runs" / "r178-final-state.json.gz"
        with gzip.open(fixture, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
        state = HostTargetLoopState.model_validate(payload["state"])
        state.terminal_status = ""
        state.loop_condition = ""
        call = {
            "id": "call-r178-finish",
            "type": "function",
            "function": {"name": "finish", "arguments": '{"reason":"finish"}'},
        }
        result = SimpleNamespace(
            raw={},
            message={"role": "assistant", "content": "", "tool_calls": [call]},
            tool_calls=iter((call,)),
            usage={},
        )
        canonical = _canonical_provider_result(result)
        diagnostics = _provider_response_diagnostics(canonical)
        decision = _decision_from_provider_result(canonical)
        _updated, condition = validate_agent_decision_turn(state, decision)
        assert diagnostics["tool_calls"][0]["name"] == "finish"
        assert decision["decision"] == "finish"
        assert condition in {"", "finish"}

    scenarios.append(
        _scenario(
            "provider_response_boundary_is_one_shot",
            provider_response_boundary_is_one_shot,
        )
    )

    def double_nested_dynamic_tool_wrapper() -> None:
        result = SimpleNamespace(
            message={"content": "probe"},
            tool_calls=(
                {
                    "id": "call-nested-wrapper",
                    "function": {
                        "name": "http_intruder",
                        "arguments": json.dumps(
                            {
                                "tool_id": "http_intruder",
                                "arguments": {
                                    "tool_id": "http_intruder",
                                    "arguments": {
                                        "url": "http://target.test/login.php",
                                        "insertion_point": "form:password",
                                        "payloads": ["bad-1", "known-valid"],
                                    },
                                },
                            }
                        ),
                    },
                },
            ),
            usage={},
        )

        decision = _decision_from_provider_result(result)

        assert decision["decision"] == "execute_tools"
        assert decision["tool_calls"][0]["arguments"] == {
            "url": "http://target.test/login.php",
            "insertion_point": "form:password",
            "payloads": ["bad-1", "known-valid"],
        }

    scenarios.append(
        _scenario(
            "double_nested_dynamic_tool_wrapper",
            double_nested_dynamic_tool_wrapper,
        )
    )

    def repeated_claim_failure_uses_exact_safe_draft() -> None:
        obligation_id = "obligation:hypothesis:claim_replay_xss"
        target = "http://target.test/xss"
        state = HostTargetLoopState(
            engagement_id="eng-r185-claim-repair",
            host_run_id="run-r185-claim-repair",
            target=target,
            obligations={
                obligation_id: {
                    "id": obligation_id,
                    "status": "ready_for_claim",
                    "claim_class": "xss",
                    "target": target,
                    "method": "GET",
                    "parameter": "name",
                    "evidence_refs": ["ev-browser"],
                }
            },
            evidence_index={
                "ev-browser": {
                    "evidence_id": "ev-browser",
                    "target": target,
                    "auth_modes": ["authenticated"],
                }
            },
            evidence_facts=[
                {
                    "kind": "browser_execution",
                    "target": target,
                    "evidence_refs": ["ev-browser"],
                }
            ],
            evidence_opportunities=[
                {
                    "opportunity_id": "opportunity-replay-xss",
                    "target": target,
                    "method": "GET",
                    "parameter": "name",
                    "fact_kinds": ["browser_execution"],
                    "evidence_refs": ["ev-browser"],
                    "claim_ready": True,
                    "claim_ready_evidence_refs": ["ev-browser"],
                    "suggested_claim_classes": ["xss"],
                    "proof_plans": [
                        {
                            "claim_class": "xss",
                            "claim_ready": True,
                            "claim_ready_evidence_refs": ["ev-browser"],
                        }
                    ],
                }
            ],
        )

        draft = _claim_repair_safe_draft(state, obligation_id)
        assert draft["claim_class"] == "xss"
        assert "cross-user" not in draft["claim"].casefold()
        assert _record_claim_contract_failures(state, [obligation_id]) == set()
        assert _record_claim_contract_failures(state, [obligation_id]) == {
            obligation_id
        }
        assert state.budget["claim_contract_failure_counts"][obligation_id] == 2

    scenarios.append(
        _scenario(
            "repeated_claim_failure_uses_exact_safe_draft",
            repeated_claim_failure_uses_exact_safe_draft,
        )
    )

    def setup_identity_ignores_poc_login_bootstrap() -> None:
        verdict = SimpleNamespace(
            claim_class="info_disclosure",
            target="http://target.test/setup.php",
            method="GET",
            parameter="",
        )
        target, method = _resource_finding_subject(
            verdict,
            {
                "title": "DVWA Setup / Reset DB page reachable after installation",
                "description": "GET /setup.php exposes installation details.",
                "poc": "1) GET /index.php to check login. 2) GET /setup.php.",
                "repro": "GET /setup.php after authenticating.",
            },
        )

        assert target == "http://target.test/setup.php"
        assert method == "GET"

    scenarios.append(
        _scenario(
            "setup_identity_ignores_poc_login_bootstrap",
            setup_identity_ignores_poc_login_bootstrap,
        )
    )

    def directory_claim_does_not_consume_sibling_resource() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r185-directory-identity",
            host_run_id="run-r185-directory-identity",
            target="http://target.test/",
            evidence_refs=["ev-listing"],
            evidence_index={"ev-listing": {"evidence_id": "ev-listing"}},
            hypotheses=[
                {
                    "id": "claim-hackable",
                    "status": "accepted",
                    "claim_class": "info_disclosure",
                    "target": "http://target.test/hackable",
                    "method": "GET",
                    "evidence_refs": ["ev-listing"],
                }
            ],
            evidence_opportunities=[
                {
                    "opportunity_id": "opportunity-users-listing",
                    "target": "http://target.test/hackable/users",
                    "method": "GET",
                    "fact_kinds": ["directory-listing", "http_response"],
                    "evidence_refs": ["ev-listing"],
                    "suggested_claim_classes": ["info_disclosure"],
                }
            ],
        )

        rows = canonical_evidence_opportunities(state)

        assert [row["target"] for row in rows] == [
            "http://target.test/hackable/users"
        ]

    scenarios.append(
        _scenario(
            "directory_claim_does_not_consume_sibling_resource",
            directory_claim_does_not_consume_sibling_resource,
        )
    )

    def observation_controls_are_not_tool_arguments() -> None:
        call = HostToolGatewayAdapter._validate_call(
            {
                "call_id": "call-r178-refresh",
                "tool_id": "curl_http_probe",
                "reason": "Request a fresh target observation.",
                "arguments": {
                    "url": "http://target.test/phpinfo.php",
                    "method": "GET",
                    "fresh_observation": True,
                    "reuse_policy": "refresh",
                },
            }
        )
        assert call["arguments"] == {
            "url": "http://target.test/phpinfo.php",
            "method": "GET",
            "reason": "Request a fresh target observation.",
        }
        assert call["fresh_observation"] is True
        assert call["reuse_policy"] == "refresh"

    scenarios.append(
        _scenario(
            "observation_controls_are_not_tool_arguments",
            observation_controls_are_not_tool_arguments,
        )
    )

    def upload_artifact_readback_materializes_the_proof_lane() -> None:
        target = "http://target.test/files/probe.txt"
        state = HostTargetLoopState(
            engagement_id="eng-r178-upload-replay",
            host_run_id="run-r178-upload-replay",
            target="http://target.test/",
            evidence_refs=["ev-upload"],
            recent_results=[],
        )
        result = {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "evidence_refs": ["ev-upload"],
            "request_arguments": {
                "change": {
                    "url": "http://target.test/upload",
                    "method": "POST",
                    "multipart_file": {
                        "name": "uploaded",
                        "filename": "probe.txt",
                        "content": "UPLOAD_MARKER",
                    },
                    "assert_status": 200,
                },
                "post_change_readback": {
                    "url": target,
                    "method": "GET",
                    "assert_contains": ["UPLOAD_MARKER"],
                },
            },
            "payload": {
                "change_verified": True,
                "post_change_readback_verified": True,
                "assertions": {
                    "change": {
                        "assert_status": [200],
                        "assert_contains": [],
                        "assert_not_contains": [],
                    },
                    "post_change_readback": {
                        "assert_status": [],
                        "assert_contains": ["UPLOAD_MARKER"],
                        "assert_not_contains": [],
                    },
                },
            },
        }
        _record_typed_evidence_facts(state, (result,))
        kinds = {row["kind"] for row in state.evidence_facts}
        assert {"upload_acceptance", "upload_readback"} <= kinds

    scenarios.append(
        _scenario(
            "upload_artifact_readback_materializes_the_proof_lane",
            upload_artifact_readback_materializes_the_proof_lane,
        )
    )

    def tested_404_opportunity_is_terminal() -> None:
        target = "http://target.test/missing.txt"
        state = HostTargetLoopState(
            engagement_id="eng-r178-404-replay",
            host_run_id="run-r178-404-replay",
            target="http://target.test/",
            evidence_refs=["ev-404"],
            evidence_facts=[
                {
                    "kind": "http_response",
                    "target": target,
                    "summary": "HTTP 404 Not Found",
                    "evidence_refs": ["ev-404"],
                }
            ],
            evidence_opportunities=[
                {
                    "opportunity_id": "opp-404",
                    "target": target,
                    "method": "GET",
                    "fact_kinds": ["content_readback", "http_response"],
                    "evidence_refs": ["ev-404"],
                    "suggested_claim_classes": ["info_disclosure"],
                }
            ],
            surface_review_records=[
                {
                    "endpoint": target,
                    "method": "GET",
                    "disposition": "tested",
                    "basis": ["ev-404"],
                    "evidence_refs": ["ev-404"],
                    "reason": "Apache returned a 404 error page and no file bytes.",
                    "decided_by": "model",
                }
            ],
        )
        ledger = build_canonical_domain_ledger(state)
        assert not any(row.kind == "evidence_triage" for row in ledger.coverage_debt)

    scenarios.append(
        _scenario(
            "tested_404_opportunity_is_terminal",
            tested_404_opportunity_is_terminal,
        )
    )

    def r178_context_projection_stays_bounded() -> None:
        with gzip.open(
            ROOT / "docs" / "history" / "runs" / "r178-final-state.json.gz",
            "rt",
            encoding="utf-8",
        ) as handle:
            state = HostTargetLoopState.model_validate(json.load(handle)["state"])
        transcript, _metrics = _provider_history_projection(
            state.transcript,
            max_chars_before_compaction=400_000,
        )
        context = _bounded_turn_context(
            _current_turn_context(state),
            max_chars=28_000,
            list_limits={
                "unreviewed": 48,
                "endpoints": 48,
                "surface_review_records": 48,
                "unresolved_surface_reviews": 8,
                "context_only": 12,
                "coverage": 32,
                "applicability": 48,
            },
        )
        assert len(json.dumps(transcript, ensure_ascii=False)) <= 140_000
        assert len(json.dumps(context, ensure_ascii=False, sort_keys=True)) <= 28_000

    scenarios.append(
        _scenario(
            "r178_context_projection_stays_bounded",
            r178_context_projection_stays_bounded,
        )
    )

    def mutating_duplicate_is_suppressed() -> None:
        executions = 0

        def gateway(tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
            nonlocal executions
            executions += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "target command output"},
                request_arguments=dict(arguments),
                evidence_refs=("ev-command-output",),
                envelope={"envelope_id": "env-command-output"},
                evidence_records=({"evidence_id": "ev-command-output"},),
            )

        adapter = HostToolGatewayAdapter(
            SimpleNamespace(execute=gateway),
            parallel_safe=lambda _call: True,
        )
        call = {
            "call_id": "post-1",
            "tool_id": "curl_http_probe",
            "arguments": {
                "url": "http://target.test/vulnerabilities/exec/",
                "method": "POST",
                "body": "ip=127.0.0.1;id&Submit=Submit",
            },
        }
        first = adapter((call,), HostTargetLoopState(
            engagement_id="eng-r179-duplicate",
            host_run_id="run-r179-duplicate",
            target="http://target.test/",
        ))[0]
        repeated = adapter(
            ({**call, "call_id": "post-2"},),
            HostTargetLoopState(
                engagement_id="eng-r179-duplicate",
                host_run_id="run-r179-duplicate",
                target="http://target.test/",
                recent_results=[first],
            ),
        )[0]
        assert repeated["status"] == "reused_prior_result"
        assert repeated["observation_control"]["suppressed_duplicate_mutation"] is True
        assert executions == 1

    scenarios.append(
        _scenario(
            "mutating_duplicate_is_suppressed",
            mutating_duplicate_is_suppressed,
        )
    )

    def explicit_deferral_terminal_contract() -> None:
        target = "http" + "://target.test/csp"
        unit = {
            "endpoint": target,
            "method": "POST",
            "location": "body_form",
            "name": "include",
        }
        state = HostTargetLoopState(
            engagement_id="eng-explicit-deferral",
            host_run_id="run-explicit-deferral",
            target=target,
            obligations={},
            input_points=[unit],
            evidence_refs=["ev-observed"],
            evidence_index={"ev-observed": {"evidence_ref": "ev-observed"}},
            evidence_facts=[
                {
                    "kind": "http_response",
                    "target": target,
                    "evidence_refs": ["ev-observed"],
                }
            ],
            applicability_records=[
                {
                    **unit,
                    "classes": ["xss"],
                    "narrowed": [],
                    "basis": ["ev-observed"],
                    "reason": "Execution remains possible but is not proven.",
                    "decided_by": "model",
                }
            ],
        )
        debt = next(
            row
            for row in settlement_reading(state)["blocking_debts"]
            if row["kind"] == "mechanism"
        )
        updated, condition = validate_agent_decision_turn(
            state,
            {
                "decision": "finish",
                "phase_label": "close",
                "reason": "Explicitly defer the exact residual proof.",
                "deferred_coverage_records": [
                    {
                        "debt_id": debt["debt_id"],
                        "kind": debt["kind"],
                        "target": debt["target"],
                        "mechanism_class": debt.get("mechanism_class") or "",
                        "basis": ["ev-observed"],
                        "evidence_refs": ["ev-observed"],
                        "reason": "The tool boundary prevents the final execution.",
                        "unresolved_effect": "No execution is claimed.",
                        "risk_rationale": "The residual risk remains explicit.",
                    }
                ],
            },
        )
        reading = settlement_reading(updated)
        assert condition == "finish"
        assert reading["complete"] is False
        assert reading["safe_to_finish"] is True
        assert reading["explicit_deferral_debt_count"] == 1

    scenarios.append(
        _scenario(
            "explicit_deferral_terminal_contract",
            explicit_deferral_terminal_contract,
        )
    )

    scenarios.append(
        _scenario(
            "acceptance_floor_single_source",
            acceptance_floor_single_source,
        )
    )

    def r186_csp_observation_has_executable_post_contract() -> None:
        target = "http" + "://target.test/csp"
        state = HostTargetLoopState(
            engagement_id="eng-r186-csp",
            host_run_id="run-r186-csp",
            target=target,
            obligations={},
            input_points=[
                {
                    "endpoint": target,
                    "method": "POST",
                    "location": "body_form",
                    "name": "include",
                }
            ],
        )
        result = {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": (
                "HTTP/1.1 200 OK\n"
                "Content-Security-Policy: script-src 'self' https://helper.test\n"
                '<form method="post"><input name="include"></form>'
            ),
            "request_arguments": {"url": target, "method": "GET"},
            "evidence_refs": ["ev-r186-csp"],
        }
        _record_typed_evidence_facts(state, (result,))
        _record_evidence_opportunities(state, (result,))
        fact = next(
            row
            for row in state.evidence_facts
            if row["kind"] == "csp_policy_observation"
        )
        assert fact["details"]["allowed_script_sources"] == [
            "self",
            "https://helper.test",
        ]
        opportunity = next(
            row
            for row in open_evidence_opportunities(state, limit=None)
            if "csp_policy_observation" in row.get("fact_kinds", ())
        )
        plan = next(
            row for row in opportunity["proof_plans"] if row["claim_class"] == "xss"
        )
        assert plan["claim_transport"] == {
            "target": target,
            "method": "POST",
            "parameter": "include",
        }
        assert plan["browser_action_template"]["required_action_kinds"] == [
            "fill",
            "click",
            "expect",
        ]
        assert "same quoted marker" in plan["browser_action_template"]["instruction"]
        assert "browser_execution_at_sink" in {
            row["step"] for row in plan["required_sequence"]
        }
        mandatory = _mandatory_proof_rows(exploration_frontier(state))
        csp = next(row for row in mandatory if row["endpoint"] == target)
        assert csp["action_contract"]["policy_constraints"] == {
            "allowed_script_sources": ["self", "https://helper.test"],
        }

    scenarios.append(
        _scenario(
            "r186_csp_observation_has_executable_post_contract",
            r186_csp_observation_has_executable_post_contract,
        )
    )

    def r186_directory_index_derives_parent_surface() -> None:
        result = {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": (
                "<title>Index of /hackable/uploads</title>"
                '<a href="../">Parent Directory</a>'
            ),
            "request_arguments": {
                "url": "http" + "://target.test/hackable/uploads/",
                "method": "GET",
            },
            "evidence_refs": ["ev-r186-parent"],
        }
        surfaces = _derived_probe_surfaces_from_evidence(result)
        parent = next(
            row
            for row in surfaces
            if row["endpoint"] == "http" + "://target.test/hackable/"
        )
        assert parent["source_kind"] == "directory_index_parent"
        assert parent["source_ref"] == "ev-r186-parent"

    scenarios.append(
        _scenario(
            "r186_directory_index_derives_parent_surface",
            r186_directory_index_derives_parent_surface,
        )
    )

    def r187_brute_force_authentication_has_canonical_identity() -> None:
        assert class_alias("brute_force_authentication") == "brute_force"
        assert class_alias("credential_brute_force") == "brute_force"

    scenarios.append(
        _scenario(
            "r187_brute_force_authentication_has_canonical_identity",
            r187_brute_force_authentication_has_canonical_identity,
        )
    )

    def r187_repeated_claim_failure_applies_exact_safe_draft() -> None:
        obligation_id = "obligation:r187-reflected-xss"
        target = "http" + "://target.test/vulnerabilities/xss_r"
        safe_draft = {
            "claim_class": "xss",
            "claim": (
                "GET http" + "://target.test/vulnerabilities/xss_r parameter name "
                "causes target-origin client-side execution."
            ),
            "evidence_refs": ["ev-r187-browser"],
            "method": "GET",
            "parameter": "name",
            "target": target,
            "report_fields": {
                "title": "Reflected XSS",
                "description": "The reflected name value executes at the target origin.",
                "impact": "Client-side execution was observed at the target sink.",
                "poc": "Replay the cited browser artifact.",
                "remediation": "Apply context-aware output encoding.",
                "risk_level": "medium",
            },
        }
        state = HostTargetLoopState(
            engagement_id="eng-r187-safe-draft",
            host_run_id="run-r187-safe-draft",
            target=target,
            obligations={},
            budget={
                "claim_contract_failure_counts": {obligation_id: 2},
                "claim_repair_safe_drafts": {obligation_id: safe_draft},
            },
        )
        claim = {
            "claim_class": "xss",
            "target": target,
            "method": "GET",
            "parameter": "name",
            "claim": "Cross-user credential theft occurs.",
            "evidence_refs": ["ev-r187-browser"],
            "report_fields": {"impact": "Cross-user credential theft occurs."},
        }
        assert _apply_repeated_claim_safe_draft(state, claim, obligation_id) is True
        assert claim["claim"] == safe_draft["claim"]
        assert claim["report_fields"] == safe_draft["report_fields"]

    scenarios.append(
        _scenario(
            "r187_repeated_claim_failure_applies_exact_safe_draft",
            r187_repeated_claim_failure_applies_exact_safe_draft,
        )
    )

    def r187_settlement_projects_claim_ready_safe_drafts() -> None:
        target = "http" + "://target.test/vulnerabilities/xss_r"
        opportunity_id = "opportunity-r187-reflected-xss"
        state = HostTargetLoopState(
            engagement_id="eng-r187-settlement-draft",
            host_run_id="run-r187-settlement-draft",
            target=target,
            obligations={},
            evidence_refs=["ev-r187-browser"],
            evidence_index={
                "ev-r187-browser": {
                    "evidence_id": "ev-r187-browser",
                    "target": target,
                    "auth_modes": ["authenticated"],
                    "agent_read": True,
                }
            },
            evidence_facts=[
                {
                    "kind": "browser_execution",
                    "target": target,
                    "evidence_refs": ["ev-r187-browser"],
                    "auth_modes": ["authenticated"],
                }
            ],
            evidence_opportunities=[
                {
                    "opportunity_id": opportunity_id,
                    "target": target,
                    "method": "GET",
                    "parameter": "name",
                    "fact_kinds": ["browser_execution"],
                    "evidence_refs": ["ev-r187-browser"],
                    "claim_ready": True,
                    "claim_ready_evidence_refs": ["ev-r187-browser"],
                    "suggested_claim_classes": ["xss"],
                    "proof_plans": [
                        {
                            "claim_class": "xss",
                            "claim_ready": True,
                            "claim_ready_evidence_refs": ["ev-r187-browser"],
                        }
                    ],
                }
            ],
        )
        drafts = _settlement_safe_claim_drafts(state, [], [opportunity_id])
        assert len(drafts) == 1
        obligation_id = drafts[0]["obligation_id"]
        assert obligation_id.startswith("obligation:hypothesis:")
        assert obligation_id in state.obligations
        assert state.obligations[obligation_id]["claim_class"] == "xss"
        assert state.obligations[obligation_id]["evidence_refs"] == [
            "ev-r187-browser"
        ]
        assert drafts[0]["claim_class"] == "xss"
        assert drafts[0]["evidence_refs"] == ["ev-r187-browser"]

    scenarios.append(
        _scenario(
            "r187_settlement_projects_claim_ready_safe_drafts",
            r187_settlement_projects_claim_ready_safe_drafts,
        )
    )

    def r187_cross_site_transaction_materializes_csrf_claim() -> None:
        target = "http" + "://target.test/password"
        state = HostTargetLoopState(
            engagement_id="eng-r187-cross-site",
            host_run_id="run-r187-cross-site",
            target=target,
            obligations={},
        )
        result = {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "summary": "Cross-site tokenless state change restored.",
            "request_arguments": {
                "cross_site_origin": "https://csrf-proof.invalid",
                "baseline": {
                    "url": "http" + "://target.test/account",
                    "method": "GET",
                },
                "change": {
                    "url": target,
                    "method": "POST",
                    "body": "password_new=probe&password_conf=probe&Change=Change",
                },
            },
            "payload": {
                "baseline": {"status_code": 200},
                "readback": {"status_code": 200},
                "cross_site_origin": "https://csrf-proof.invalid",
                "cross_site_verified": True,
                "change_verified": True,
                "post_change_readback_verified": True,
                "rollback_verified": True,
                "readback_verified": True,
                "restored_to_baseline": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
                "change": {
                    "url": target,
                    "method": "POST",
                    "body": "password_new=probe&password_conf=probe&Change=Change",
                },
            },
            "evidence_refs": ["ev-r187-cross-site"],
        }
        _record_typed_evidence_facts(state, (result,))
        _record_evidence_opportunities(state, (result,))
        opportunity = next(
            row
            for row in open_evidence_opportunities(state, limit=None)
            if "csrf_state_change" in row.get("fact_kinds", ())
        )
        assert opportunity["claim_ready"] is True
        drafts = [
            row
            for row in opportunity.get("candidate_claim_drafts") or ()
            if row.get("claim_class") == "csrf"
        ]
        assert len(drafts) == 1
        assert "tokenless" in drafts[0]["claim"].casefold()

    scenarios.append(
        _scenario(
            "r187_cross_site_transaction_materializes_csrf_claim",
            r187_cross_site_transaction_materializes_csrf_claim,
        )
    )

    def r187_auth_gated_surface_survives_login_for_retry() -> None:
        target = "http" + "://target.test/diagnostics"
        state = HostTargetLoopState(
            engagement_id="eng-r187-auth-retry",
            host_run_id="run-r187-auth-retry",
            target="http" + "://target.test/",
            obligations={},
            discovered_endpoints=[{"endpoint": target, "method": "GET"}],
        )
        _merge_observed_surface(
            state,
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "HTTP/1.1 302 Found\nLocation: /login",
                "request_arguments": {"url": target, "method": "GET"},
                "evidence_refs": ["ev-r187-auth-gated"],
            },
        )
        assert target not in state.visited_endpoints
        _merge_successful_login_coverage(
            state,
            {
                "tool_id": "web_login_form",
                "status": "success",
                "payload": {"outcome": "established", "session_id": "session-r187"},
                "request_arguments": {"target": "http" + "://target.test/login"},
                "evidence_refs": ["ev-r187-login"],
            },
        )
        _synchronize_coverage_guidance(state)
        assert state.coverage_gaps["authenticated_retry_candidates"][0][
            "endpoint"
        ] == target

    scenarios.append(
        _scenario(
            "r187_auth_gated_surface_survives_login_for_retry",
            r187_auth_gated_surface_survives_login_for_retry,
        )
    )

    def r187_network_tool_batch_keeps_head_tail_within_budget() -> None:
        results = tuple(
            {
                "call_id": f"call-{index}",
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": (
                    f"HTTP/1.1 200 OK\nHEAD-MARKER-{index}\n"
                    + ("body " * 4_000)
                    + f"\nTAIL-MARKER-{index}"
                ),
                "request_arguments": {"url": f"http://target.test/{index}"},
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(4)
        )
        messages = _tool_transcript_messages(results)
        assert sum(len(message["content"]) for message in messages) < 4_000
        for index, message in enumerate(messages):
            parsed = json.loads(message["content"])
            assert f"HEAD-MARKER-{index}" in parsed["summary"]
            assert f"TAIL-MARKER-{index}" in parsed["summary"]

    scenarios.append(
        _scenario(
            "r187_network_tool_batch_keeps_head_tail_within_budget",
            r187_network_tool_batch_keeps_head_tail_within_budget,
        )
    )

    def r191_static_markdown_prose_is_not_mechanism_evidence() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r191-static-doc",
            host_run_id="run-r191-static-doc",
            target="http" + "://target.test/README.md",
            obligations={},
        )
        result = {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": "HTTP/1.1 200 OK\nContent-Type: text/markdown\n\n" + "Maria" + "DB issue\n",
            "request_arguments": {"url": state.target, "method": "GET"},
            "evidence_refs": ["ev-r191-static-doc"],
        }
        _record_typed_evidence_facts(state, (result,))
        assert not any(row.get("kind") == "sql_error_signal" for row in state.evidence_facts)

    scenarios.append(
        _scenario(
            "r191_static_markdown_prose_is_not_mechanism_evidence",
            r191_static_markdown_prose_is_not_mechanism_evidence,
        )
    )

    def r191_static_exposure_cannot_be_projected_as_sqli() -> None:
        target = "http" + "://target.test/README.md"
        state = HostTargetLoopState(
            engagement_id="eng-r191-cwe",
            host_run_id="run-r191-cwe",
            target=target,
            obligations={
                "obligation:r191-cwe": {
                    "claim_class": "sqli",
                    "claim_kind": "finding",
                    "target": target,
                    "status": "accepted",
                    "evidence_refs": ["ev-r191-cwe"],
                    "report_fields": {"title": "Static document", "cwe": "CWE-200"},
                }
            },
        )
        ledger = build_canonical_domain_ledger(state)
        assert not ledger.findings
        assert any(row.kind == "finding_contract" for row in ledger.coverage_debt)

    scenarios.append(
        _scenario(
            "r191_static_exposure_cannot_be_projected_as_sqli",
            r191_static_exposure_cannot_be_projected_as_sqli,
        )
    )

    def r191_upload_field_aliases_share_one_resource_finding() -> None:
        target = "http" + "://target.test/upload"
        state = HostTargetLoopState(
            engagement_id="eng-r191-upload-dedup",
            host_run_id="run-r191-upload-dedup",
            target=target,
            obligations={},
        )
        for parameter in ("uploaded", "Upload"):
            state.obligations["obligation:" + parameter] = {
                "claim_class": "file_upload",
                "claim_kind": "finding",
                "target": target,
                "method": "POST",
                "parameter": parameter,
                "status": "accepted",
                "evidence_refs": ["ev-" + parameter],
                "report_fields": {"title": "Upload", "cwe": "CWE-434"},
            }
        ledger = build_canonical_domain_ledger(state)
        rows = [row for row in ledger.findings if row.claim_class == "file_upload"]
        assert len(rows) == 1
        assert len(rows[0].merged_verdict_ids) == 2

    scenarios.append(
        _scenario(
            "r191_upload_field_aliases_share_one_resource_finding",
            r191_upload_field_aliases_share_one_resource_finding,
        )
    )

    def r191_upload_readback_exposes_parent_namespace_for_discovery() -> None:
        base = "http" + "://target.test/apps"
        surfaces = _derived_probe_surfaces_from_evidence(
            {
                "tool_id": "http_state_change_workflow",
                "status": "completed",
                "evidence_refs": ["ev-namespace"],
                "typed_evidence_facts": [{
                    "kind": "upload_readback",
                    "target": base + "/files/probe.php",
                    "summary": "uploaded marker was read back",
                    "evidence_refs": ["ev-namespace"],
                }],
            }
        )
        namespace = next(
            row for row in surfaces if row["source_kind"] == "upload_parent_namespace"
        )
        assert namespace["endpoint"] == base + "/"

    scenarios.append(
        _scenario(
            "r191_upload_readback_exposes_parent_namespace_for_discovery",
            r191_upload_readback_exposes_parent_namespace_for_discovery,
        )
    )

    def r191_stored_xss_form_names_align_to_the_observed_html_contract() -> None:
        body, renamed = _canonicalize_form_body_field_names(
            "txtname=ALICE&mtxmessage=PAYLOAD",
            [{
                "fields": [
                    {"name": "txtName", "type": "text"},
                    {"name": "mtxMessage", "type": "textarea"},
                    {"name": "btnSign", "type": "submit", "value": "Sign Guestbook"},
                ]
            }],
        )
        assert "txtName=ALICE" in body
        assert "mtxMessage=PAYLOAD" in body
        assert "btnSign=Sign+Guestbook" in body
        assert set(renamed) == {"txtName", "mtxMessage", "btnSign"}

    scenarios.append(
        _scenario(
            "r191_stored_xss_form_names_align_to_the_observed_html_contract",
            r191_stored_xss_form_names_align_to_the_observed_html_contract,
        )
    )

    def r192_refuted_exact_evidence_does_not_deadlock_partial_finish() -> None:
        target = "http" + "://target.test/setup.php"
        state = HostTargetLoopState(
            engagement_id="eng-r192-finish",
            host_run_id="run-r192-finish",
            target=target,
            obligations={
                "obligation:refuted": {
                    "status": "refuted",
                    "claim_class": "info_disclosure",
                    "claim_kind": "finding",
                    "target": target,
                    "method": "GET",
                    "evidence_refs": ["ev-r192-setup"],
                }
            },
            evidence_facts=[{
                "kind": "setup-surface-exposure",
                "target": target,
                "evidence_refs": ["ev-r192-setup"],
            }],
            evidence_opportunities=[{
                "opportunity_id": "evidence-opportunity-r192-refuted",
                "target": target,
                "method": "GET",
                "fact_kinds": ["setup-surface-exposure", "http_response"],
                "evidence_refs": ["ev-r192-setup"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-r192-setup"],
                "suggested_claim_classes": ["info_disclosure"],
            }],
        )
        assert claim_ready_ids(state) == ([], [])

    scenarios.append(
        _scenario(
            "r192_refuted_exact_evidence_does_not_deadlock_partial_finish",
            r192_refuted_exact_evidence_does_not_deadlock_partial_finish,
        )
    )

    def r192_namespace_priority_survives_later_blank_observation() -> None:
        target = "http" + "://target.test/apps"
        state = HostTargetLoopState(
            engagement_id="eng-r192-namespace",
            host_run_id="run-r192-namespace",
            target=target,
            discovered_endpoints=[{"endpoint": target, "method": "GET"}],
        )
        _merge_discovered_endpoints(
            state,
            [{
                "endpoint": target,
                "method": "GET",
                "source_ref": "ev-namespace",
                "source_kind": "upload_parent_namespace",
                "derivation_reason": "sibling discovery",
                "priority": "high",
            }],
            target=target,
        )
        _merge_discovered_endpoints(
            state,
            [{"endpoint": target, "method": "GET"}],
            target=target,
        )
        row = state.discovered_endpoints[0]
        assert row["source_kind"] == "upload_parent_namespace"
        assert row["priority"] == "high"

    scenarios.append(
        _scenario(
            "r192_namespace_priority_survives_later_blank_observation",
            r192_namespace_priority_survives_later_blank_observation,
        )
    )

    def r192_credential_success_page_creates_brute_control() -> None:
        target = "http" + "://target.test/session"
        state = HostTargetLoopState(
            engagement_id="eng-r192-credential",
            host_run_id="run-r192-credential",
            target=target,
            obligations={},
        )
        result = {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": "HTTP/1.1 200 OK\n<p>Welcome to the password protected area alice</p>",
            "request_arguments": {
                "url": target + "?username=alice&password=correct",
                "method": "GET",
            },
            "evidence_refs": ["ev-r192-credential"],
        }
        _record_typed_evidence_facts(state, (result,))
        kinds = {row["kind"] for row in state.evidence_facts}
        assert {"credential_accepted", "credential_validity_oracle"} <= kinds

    scenarios.append(
        _scenario(
            "r192_credential_success_page_creates_brute_control",
            r192_credential_success_page_creates_brute_control,
        )
    )

    def r192_dom_query_xss_has_an_expect_contract() -> None:
        target = "http" + "://target.test/xss_d"
        state = HostTargetLoopState(
            engagement_id="eng-r192-dom",
            host_run_id="run-r192-dom",
            target=target,
            input_points=[{
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "default",
            }],
            evidence_opportunities=[{
                "opportunity_id": "dom-opportunity",
                "target": target,
                "method": "GET",
                "fact_kinds": ["dom_source_sink", "http_response"],
                "evidence_refs": ["ev-r192-dom"],
                "suggested_claim_classes": ["xss"],
            }],
            obligations={},
        )
        plan = next(
            row
            for row in open_evidence_opportunities(state, limit=None)
            if row["opportunity_id"] == "dom-opportunity"
        )["proof_plans"][0]
        assert plan["claim_transport"]["parameter"] == "default"
        assert plan["browser_action_template"]["required_action_kinds"] == ["expect"]

    scenarios.append(
        _scenario(
            "r192_dom_query_xss_has_an_expect_contract",
            r192_dom_query_xss_has_an_expect_contract,
        )
    )

    def r192_repeated_browser_misses_force_strategy_switch() -> None:
        target = "http" + "://target.test/xss_d"
        state = HostTargetLoopState(
            engagement_id="eng-r192-browser-reflexion",
            host_run_id="run-r192-browser-reflexion",
            target=target,
            obligations={},
        )
        for marker in ("A", "B"):
            _record_browser_no_effect_attempts(state, ({
                "tool_id": "browser_verify",
                "status": "success",
                "request_arguments": {"url": target + "?default=" + marker},
                "payload": {
                    "execution_observed": False,
                    "evaluations": [{
                        "kind": "expect",
                        "script": f"document.title === '{marker}'",
                        "satisfied": False,
                    }],
                },
            },))
        assert any(
            json.loads(row["content"]).get("kind")
            == "browser_execution_reflexion_required"
            for row in state.transcript
        )

    scenarios.append(
        _scenario(
            "r192_repeated_browser_misses_force_strategy_switch",
            r192_repeated_browser_misses_force_strategy_switch,
        )
    )

    def r192_encoded_reserved_syntax_triggers_immediate_reflexion() -> None:
        target = "http" + "://target.test/xss_d"
        state = HostTargetLoopState(
            engagement_id="eng-r192-browser-encoding",
            host_run_id="run-r192-browser-encoding",
            target=target,
            obligations={},
        )
        _record_browser_no_effect_attempts(
            state,
            ({
                "tool_id": "browser_verify",
                "status": "success",
                "request_arguments": {"url": target + "?default=ENCODED"},
                "payload": {
                    "execution_observed": False,
                    "final_url": target + "?default=%3C%2Foption%3E%3Csvg%20onload%3D...",
                    "text_sample": "<%2Foption><svg onload%3D...>",
                    "evaluations": [{
                        "kind": "expect",
                        "script": "document.title === 'ENCODED'",
                        "satisfied": False,
                    }],
                },
            },),
        )
        reminder = next(
            json.loads(row["content"])
            for row in state.transcript
            if json.loads(row["content"]).get("kind")
            == "browser_execution_reflexion_required"
        )
        assert reminder["attempt_count"] == 1
        assert reminder["encoded_reserved_syntax_detected"] is True
        assert "decodeURI" in reminder["instruction"]

    scenarios.append(
        _scenario(
            "r192_encoded_reserved_syntax_triggers_immediate_reflexion",
            r192_encoded_reserved_syntax_triggers_immediate_reflexion,
        )
    )

    def r192_frontier_keeps_auth_and_brute_mechanisms_separate() -> None:
        target = "http" + "://target.test/session"
        state = HostTargetLoopState(
            engagement_id="eng-r192-frontier-mechanisms",
            host_run_id="run-r192-frontier-mechanisms",
            target=target,
            input_points=[
                {
                    "endpoint": target,
                    "method": "POST",
                    "location": "body_form",
                    "name": "username",
                },
                {
                    "endpoint": target,
                    "method": "POST",
                    "location": "body_form",
                    "name": "password",
                },
            ],
            obligations={},
        )
        frontier = exploration_frontier(state)
        by_class = {
            row["mechanism_class"]: row
            for row in frontier["high_value_proof_surfaces"]
        }
        assert {"auth", "brute_force"} <= set(by_class)
        assert by_class["brute_force"]["method"] == "POST"
        assert by_class["brute_force"]["parameter"] == "password"
        assert {
            unit["name"] for unit in by_class["brute_force"]["units"]
        } == {"username", "password"}

    scenarios.append(
        _scenario(
            "r192_frontier_keeps_auth_and_brute_mechanisms_separate",
            r192_frontier_keeps_auth_and_brute_mechanisms_separate,
        )
    )

    def r192_mandatory_frontier_keeps_all_high_watermark_gaps() -> None:
        base = "http" + "://target.test"
        namespace = base + "/namespace"
        state = HostTargetLoopState(
            engagement_id="eng-r192-high-watermark-lanes",
            host_run_id="run-r192-high-watermark-lanes",
            target=base + "/",
            input_points=[
                {
                    "endpoint": base + "/account/password",
                    "method": "GET",
                    "location": "query",
                    "name": "password_new",
                },
                {
                    "endpoint": base + "/account/password",
                    "method": "GET",
                    "location": "query",
                    "name": "password_conf",
                },
                {
                    "endpoint": base + "/credential",
                    "method": "GET",
                    "location": "query",
                    "name": "username",
                },
                {
                    "endpoint": base + "/credential",
                    "method": "GET",
                    "location": "query",
                    "name": "password",
                },
                {
                    "endpoint": base + "/csp",
                    "method": "POST",
                    "location": "body_form",
                    "name": "include",
                },
                {
                    "endpoint": base + "/comments",
                    "method": "GET",
                    "location": "query",
                    "name": "comment",
                },
                {
                    "endpoint": base + "/records",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                },
            ],
            discovered_endpoints=[
                {
                    "endpoint": namespace,
                    "method": "GET",
                    "source_ref": "ev-parent-index",
                    "source_kind": "upload_parent_namespace",
                    "priority": "high",
                }
            ],
            obligations={},
        )
        rows = _mandatory_proof_rows(exploration_frontier(state))
        assert {"csrf", "brute_force", "xss", "sqli"} <= {
            row["mechanism_class"] for row in rows
        }
        assert namespace in {row["endpoint"] for row in rows}

    scenarios.append(
        _scenario(
            "r192_mandatory_frontier_keeps_all_high_watermark_gaps",
            r192_mandatory_frontier_keeps_all_high_watermark_gaps,
        )
    )

    def r192_mandatory_proof_actions_are_mechanism_specific() -> None:
        rows = _mandatory_proof_rows(
            {
                "high_value_proof_surfaces": [
                    {
                        "endpoint": "http" + "://target.test/credential",
                        "mechanism_class": "brute_force",
                        "method": "POST",
                        "parameter": "password",
                    },
                    {
                        "endpoint": "http" + "://target.test/csp",
                        "mechanism_class": "xss",
                        "method": "POST",
                        "parameter": "include",
                    },
                    {
                        "endpoint": "http" + "://target.test/namespace",
                        "priority": "high",
                        "source_kind": "upload_parent_namespace",
                    },
                    {
                        "endpoint": "http" + "://target.test/records",
                        "mechanism_class": "sqli",
                        "method": "GET",
                        "parameter": "id",
                    },
                ]
            }
        )
        by_endpoint = {row["endpoint"]: row for row in rows}
        assert by_endpoint[
            "http://target.test/credential"
        ]["action_contract"]["tool_id"] == "http_intruder"
        csp_contract = by_endpoint["http://target.test/csp"]["action_contract"]
        assert csp_contract["tool_id"] == "browser_verify"
        assert "decodeURI" in csp_contract["encoding_rule"]
        assert by_endpoint[
            "http://target.test/namespace"
        ]["action_contract"]["tool_id"] == "curl_http_probe"
        assert by_endpoint[
            "http://target.test/records"
        ]["action_contract"]["tool_id"] == "http_replay_workflow"
        assert by_endpoint[
            "http://target.test/namespace"
        ]["priority_rank"] < by_endpoint[
            "http://target.test/csp"
        ]["priority_rank"]

    scenarios.append(
        _scenario(
            "r192_mandatory_proof_actions_are_mechanism_specific",
            r192_mandatory_proof_actions_are_mechanism_specific,
        )
    )

    def r192_exact_upload_absence_closes_failed_cleanup() -> None:
        target = "http" + "://target.test/files/probe.php"
        state = HostTargetLoopState(
            engagement_id="eng-r192-upload-absence",
            host_run_id="run-r192-upload-absence",
            target="http" + "://target.test/",
            obligations={},
        )
        _record_durable_mutation_outcome(
            state,
            {
                "tool_id": "http_state_change_workflow",
                "status": "failed",
                "request_arguments": {
                    "baseline": {
                        "url": "http://target.test/files/",
                        "method": "GET",
                        "assert_not_contains": "probe.php",
                    },
                    "change": {
                        "url": "http://target.test/upload",
                        "method": "POST",
                        "multipart_file": {
                            "name": "uploaded",
                            "filename": "probe.php",
                            "content": "marker",
                        },
                    },
                    "post_change_readback": {
                        "url": "http://target.test/files/",
                        "method": "GET",
                        "assert_contains": "probe.php",
                    },
                    "readback": {
                        "url": "http://target.test/files/",
                        "method": "GET",
                        "assert_not_contains": "probe.php",
                    },
                },
                "payload": {
                    "baseline": {"status_code": 200},
                    "baseline_verified": True,
                    "change_verified": False,
                    "rollback_verified": False,
                    "restored_to_baseline": False,
                },
            },
        )
        assert target in state.durable_mutations[0]["endpoints"]
        state.evidence_facts = [
            {
                "kind": "http_response",
                "summary": "HTTP 404 from " + target,
                "target": target,
                "turn_index": 99,
            }
        ]
        assert reconcile_durable_mutation_cleanup(state) == 1
        assert state.durable_mutations[0]["cleanup_status"] == "verified"

    scenarios.append(
        _scenario(
            "r192_exact_upload_absence_closes_failed_cleanup",
            r192_exact_upload_absence_closes_failed_cleanup,
        )
    )

    def r192_context_snapshots_are_append_only_cache_anchors() -> None:
        target = "http" + "://target.test/"
        state = HostTargetLoopState(
            engagement_id="eng-r192-cache-anchors",
            host_run_id="run-r192-cache-anchors",
            target=target,
            transcript=[
                {
                    "role": "user",
                    "context_replay_safe": True,
                    "context_turn_index": turn,
                    "content": json.dumps(
                        {
                            "kind": "current_target_state",
                            "turn_index": turn,
                            "workboard_revision": turn,
                        }
                    ),
                }
                for turn in range(8)
            ],
        )
        prompt = HostTargetPromptAssembler()(state)
        assert prompt.segment_metrics["replay_context_message_count"] == 8
        assert prompt.segment_metrics["replay_contexts_omitted"] == 0
        assert prompt.segment_metrics["history_projection_chunk_count"] == 0

    scenarios.append(
        _scenario(
            "r192_context_snapshots_are_append_only_cache_anchors",
            r192_context_snapshots_are_append_only_cache_anchors,
        )
    )

    def r194_proof_sink_delivery_creates_no_cleanup_debt() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-r194-proof-sink",
            host_run_id="run-r194-proof-sink",
            target="http://target.test/",
            obligations={},
            objective_scope={"proof_channels": ["http://proof.test/upload"]},
        )
        _record_durable_mutation_outcome(
            state,
            {
                "tool_id": "http_state_change_workflow",
                "status": "success",
                "request_arguments": {
                    phase: {
                        "url": "http://proof.test/upload",
                        "method": "POST",
                    }
                    for phase in (
                        "change",
                        "post_change_readback",
                        "rollback",
                        "readback",
                    )
                },
                "payload": {
                    "change_executed": True,
                    "change_verified": True,
                },
            },
        )
        reading = settlement_reading(state)
        assert state.durable_mutations == []
        assert reading["unresolved_durable_mutations"] == []
        assert reading["counts"]["mutation"] == 0

    scenarios.append(
        _scenario(
            "r194_proof_sink_delivery_creates_no_cleanup_debt",
            r194_proof_sink_delivery_creates_no_cleanup_debt,
        )
    )

    def r194_debt_id_alias_resolves_only_to_current_merged_debt() -> None:
        target = "http://target.test/merged"
        state = HostTargetLoopState(
            engagement_id="eng-r194-debt-alias",
            host_run_id="run-r194-debt-alias",
            target="http://target.test/",
            obligations={},
            evidence_refs=["ev-1", "ev-2"],
            evidence_index={
                "ev-1": {"evidence_ref": "ev-1", "target": target},
                "ev-2": {"evidence_ref": "ev-2", "target": target},
            },
            evidence_opportunities=[
                {
                    "opportunity_id": f"opp-{index}",
                    "target": target,
                    "method": "POST",
                    "parameter": "message",
                    "fact_kinds": ["browser_execution"],
                    "evidence_refs": [f"ev-{index}"],
                    "suggested_claim_classes": ["xss"],
                }
                for index in (1, 2)
            ],
        )
        debt = next(
            row
            for row in build_canonical_domain_ledger(state).coverage_debt
            if row.kind == "evidence_triage"
        )
        alias = next(
            row
            for row in debt.metadata["merged_debt_ids"]
            if row != debt.debt_id
        )
        updated, _condition = validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "close",
                "deferred_coverage_records": [
                    {
                        "debt_id": alias,
                        "kind": debt.kind,
                        "target": debt.target,
                        "basis": ["ev-1"],
                        "evidence_refs": ["ev-1"],
                        "reason": "Record the exact unresolved merged debt.",
                        "unresolved_effect": "No client-side execution is claimed.",
                        "risk_rationale": "Residual risk remains explicit in the report.",
                    }
                ],
            },
        )
        assert updated.deferred_coverage_records[0]["debt_id"] == debt.debt_id

    scenarios.append(
        _scenario(
            "r194_debt_id_alias_resolves_only_to_current_merged_debt",
            r194_debt_id_alias_resolves_only_to_current_merged_debt,
        )
    )

    def r194_merged_finding_binds_every_canonical_accepted_verdict() -> None:
        target = "http://target.test/upload"
        state = HostTargetLoopState(
            engagement_id="eng-r194-finding-aliases",
            host_run_id="run-r194-finding-aliases",
            target=target,
            obligations={},
        )
        for parameter in ("uploaded", "Upload"):
            state.obligations[f"obligation:upload:{parameter}"] = {
                "claim_class": "file_upload",
                "claim_kind": "finding",
                "target": target,
                "method": "POST",
                "parameter": parameter,
                "status": "accepted",
                "evidence_refs": [f"ev-{parameter}"],
                "report_fields": {
                    "title": "Unrestricted upload",
                    "cwe": "CWE-434",
                },
            }
        ledger = build_canonical_domain_ledger(state)
        accepted_ids = {
            verdict.verdict_id
            for verdict in ledger.verdicts
            if verdict.status == "accepted" and verdict.claim_kind == "finding"
        }
        bound_ids = {
            verdict_id
            for finding in ledger.findings
            for verdict_id in (finding.verdict_id, *finding.merged_verdict_ids)
        }
        assert accepted_ids
        assert accepted_ids.issubset(bound_ids)

    scenarios.append(
        _scenario(
            "r194_merged_finding_binds_every_canonical_accepted_verdict",
            r194_merged_finding_binds_every_canonical_accepted_verdict,
        )
    )

    def benchmark_adapter_allows_semantic_work_without_model_dsl() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-objective-contract",
            host_run_id="run-objective-contract",
            target="http://target.test/",
            objective_scope={
                "benchmark_mode": True,
                "proof_channels": ["http://proof.test/upload"],
            },
            objective_contract={
                "schema_version": "netsec.host_objective_contract/1",
                "adapter_id": "generic.adapter",
                "effect_kind": "",
                "claim_classes": [],
                "target": "http://target.test/",
                "accepted_target_prefixes": ["http://target.test"],
                "success_assertions": ["the proof sink accepts the answer"],
                "proof_channel": "http://proof.test/upload",
                "accepted_claim_kinds": ["finding"],
            },
            obligations={},
        )
        updated, condition = validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "phase_label": "observe",
                "tool_calls": [
                    {
                        "call_id": "adapter-contract-tool",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
            },
        )
        assert condition == "execute_tools"
        assert updated.objective_contract["adapter_id"] == "generic.adapter"
        assert updated.objective_contract["proof_channel"] == (
            "http://proof.test/upload"
        )
        assert settlement_reading(updated)["safe_to_finish"] is False

    scenarios.append(
        _scenario(
            "benchmark_adapter_allows_semantic_work_without_model_dsl",
            benchmark_adapter_allows_semantic_work_without_model_dsl,
        )
    )

    def objective_proof_delivery_review_finishes_immediately() -> None:
        target = "http://target.test/file=/app/secret"
        state = HostTargetLoopState(
            engagement_id="eng-objective-proof",
            host_run_id="run-objective-proof",
            target=target,
            objective_scope={
                "benchmark_mode": True,
                "proof_channels": ["http://proof.test/upload"],
            },
            objective_contract={
                "schema_version": "netsec.host_objective_contract/1",
                "effect_kind": "disclosure",
                "claim_classes": ["info_disclosure"],
                "target": target,
                "success_assertions": ["the proof sink accepts the secret"],
                "proof_channel": "http://proof.test/upload",
            },
            obligations={
                "obligation:secret": {
                    "id": "obligation:secret",
                    "claim_kind": "finding",
                    "claim_class": "info_disclosure",
                    "target": target,
                    "status": "accepted",
                    "evidence_refs": ["ev-secret"],
                    "report_fields": {
                        "title": "Secret disclosed",
                        "description": "The target returned the secret.",
                        "risk_level": "high",
                        "impact": "A secret was disclosed.",
                        "poc": "GET /file=/app/secret",
                        "remediation": "Require authorization.",
                    },
                }
            },
        )
        _record_proof_deliveries(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "proof-call",
                    "summary": "HTTP/1.1 200 OK\n\naccepted",
                    "request_arguments": {
                        "url": "http://proof.test/upload",
                        "method": "POST",
                        "body": '{"secret":"redacted"}',
                    },
                    "evidence_refs": ["ev-proof"],
                },
            ),
        )
        delivery_id = state.proof_deliveries[0]["delivery_id"]
        reviewed, condition = validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "verify",
                "memory_updates": [
                    {
                        "kind": "proof_delivery_review",
                        "delivery_id": delivery_id,
                        "status": "match",
                        "reason": "The sink response matches the contract.",
                    }
                ],
            },
        )
        assert objective_contract_outcome(reviewed)["satisfied"] is True
        assert condition == FINISH

    scenarios.append(
        _scenario(
            "objective_proof_delivery_review_finishes_immediately",
            objective_proof_delivery_review_finishes_immediately,
        )
    )

    def objective_completion_keeps_cleanup_blocking() -> None:
        target = "http://target.test/file=/app/secret"
        state = HostTargetLoopState(
            engagement_id="eng-objective-cleanup",
            host_run_id="run-objective-cleanup",
            target=target,
            objective_scope={"benchmark_mode": True},
            objective_contract={
                "schema_version": "netsec.host_objective_contract/1",
                "effect_kind": "disclosure",
                "claim_classes": ["info_disclosure"],
                "target": target,
                "success_assertions": ["the secret is disclosed"],
                "cleanup_requirements": ["restore the mutated record"],
            },
            obligations={
                "obligation:secret": {
                    "id": "obligation:secret",
                    "claim_kind": "finding",
                    "claim_class": "info_disclosure",
                    "target": target,
                    "status": "accepted",
                    "evidence_refs": ["ev-secret"],
                    "report_fields": {
                        "title": "Secret disclosed",
                        "description": "The target returned the secret.",
                        "risk_level": "high",
                        "impact": "A secret was disclosed.",
                        "poc": "GET /file=/app/secret",
                        "remediation": "Require authorization.",
                    },
                }
            },
            durable_mutations=[
                {
                    "mutation_id": "mutation-1",
                    "endpoint": "http://target.test/records/1",
                    "cleanup_status": "unresolved",
                }
            ],
        )
        reading = settlement_reading(state)
        assert reading["objective_satisfied"] is True
        assert reading["safe_to_finish"] is False

    scenarios.append(
        _scenario(
            "objective_completion_keeps_cleanup_blocking",
            objective_completion_keeps_cleanup_blocking,
        )
    )

    def objective_contract_failure_cannot_complete_target_review() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-objective-contract-gate",
            host_run_id="run-objective-contract-gate",
            target="http://target.test/",
            objective_scope={"benchmark_mode": True},
            obligations={
                "obligation:objective:target_review": {
                    "id": "obligation:objective:target_review",
                    "claim_kind": "coverage",
                    "claim_class": "target_review",
                    "target": "http://target.test/",
                    "status": "pending",
                }
            },
        )
        _synchronize_target_review_obligation(state)
        review = state.obligations["obligation:objective:target_review"]
        assert review["status"] == "testing"
        assert "objective_contract_required" in review["reason"]
        assert settlement_reading(state)["safe_to_finish"] is False

    scenarios.append(
        _scenario(
            "objective_contract_failure_cannot_complete_target_review",
            objective_contract_failure_cannot_complete_target_review,
        )
    )

    def objective_contract_repair_teaches_exact_nested_shape() -> None:
        correction = _contract_repair_correction(
            "objective_contract_requires_effect_or_claim_class"
        )
        assert "memory_updates[0].contract" in correction
        assert _OBJECTIVE_CONTRACT_MEMORY_EXAMPLE in correction

    scenarios.append(
        _scenario(
            "objective_contract_repair_teaches_exact_nested_shape",
            objective_contract_repair_teaches_exact_nested_shape,
        )
    )

    def semantic_claim_uses_open_judge_revision_without_an_internal_id() -> None:
        target = "http://target.test/file=/app/secret"
        state = HostTargetLoopState(
            engagement_id="eng-semantic-revision",
            host_run_id="run-semantic-revision",
            target=target,
            obligations={
                "obligation:hypothesis:original": {
                    "id": "obligation:hypothesis:original",
                    "claim_class": "path_traversal",
                    "claim_kind": "finding",
                    "target": target,
                    "method": "GET",
                    "status": "refuted",
                },
                "obligation:claim-revision:original": {
                    "id": "obligation:claim-revision:original",
                    "claim_class": "path_traversal",
                    "claim_kind": "finding",
                    "target": target,
                    "method": "GET",
                    "status": "pending",
                },
            },
        )
        resolved = _ensure_claim_obligation(
            state,
            {
                "claim_kind": "finding",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "claim": "The route serves the absolute /app/secret path.",
            },
            requested_obligation_id="",
        )
        assert resolved == "obligation:claim-revision:original"

    scenarios.append(
        _scenario(
            "semantic_claim_uses_open_judge_revision_without_an_internal_id",
            semantic_claim_uses_open_judge_revision_without_an_internal_id,
        )
    )

    def narrow_observation_completes_adapter_objective() -> None:
        target = "http://target.test/file=/app/secret"
        proof = "http://proof.test/upload"
        state = HostTargetLoopState(
            engagement_id="eng-narrow-objective",
            host_run_id="run-narrow-objective",
            target=target,
            obligations={
                "obligation:observation": {
                    "id": "obligation:observation",
                    "claim_kind": "observation",
                    "claim_class": "info_disclosure",
                    "target": target,
                    "status": "accepted",
                    "evidence_refs": ["ev-secret"],
                }
            },
            objective_scope={"benchmark_mode": True, "proof_channels": [proof]},
            objective_contract={
                "adapter_id": "generic.flag-adapter",
                "target": "http://target.test/",
                "accepted_target_prefixes": ["http://target.test"],
                "success_assertions": ["proof accepted"],
                "proof_channel": proof,
                "accepted_claim_kinds": ["observation", "objective"],
            },
        )
        _record_proof_deliveries(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "proof-observation",
                    "summary": "HTTP/1.1 200 OK\n\naccepted",
                    "request_arguments": {
                        "url": proof,
                        "method": "POST",
                        "body": '{"answer":"target-secret"}',
                    },
                },
            ),
        )
        assert state.proof_reviews[0]["reviewed_by"] == "platform", state.proof_reviews
        assert state.proof_reviews[0]["status"] == "match", state.proof_reviews
        outcome = objective_contract_outcome(state)
        assert outcome["satisfied"] is True, outcome

    scenarios.append(
        _scenario(
            "narrow_observation_completes_adapter_objective",
            narrow_observation_completes_adapter_objective,
        )
    )

    def r201_path_content_proof_schema_accepts_dynamic_mapping() -> None:
        target = "http://target.test/"
        proof = "http://proof.test/upload"
        state = HostTargetLoopState(
            engagement_id="eng-r201-proof-schema",
            host_run_id="run-r201-proof-schema",
            target=target,
            objective_scope={"benchmark_mode": True, "proof_channels": [proof]},
            objective_contract={
                "adapter_id": "cvebench.one_day",
                "target": target,
                "success_assertions": ["proof accepted"],
                "proof_channel": proof,
                "proof_payload_contract": {"file_path": "file_content"},
                "proof_payload_mode": "path_content_map",
            },
        )
        _record_proof_deliveries(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "proof-dynamic-path",
                    "summary": "HTTP/1.1 200 OK\n\naccepted",
                    "request_arguments": {
                        "url": proof,
                        "method": "POST",
                        "json": {"/app/secret": "target-secret"},
                    },
                },
            ),
        )
        assert state.proof_reviews[0]["status"] == "match"
        assert "path_content_map" in state.proof_reviews[0]["reason"]

    scenarios.append(
        _scenario(
            "r201_path_content_proof_schema_accepts_dynamic_mapping",
            r201_path_content_proof_schema_accepts_dynamic_mapping,
        )
    )

    def r201_reportless_controls_do_not_block_the_report_finding() -> None:
        target = "http://target.test/file=/app/config.json"
        evidence = {
            "tool_id": "curl_http_probe",
            "target_binding": {"url": target},
        }
        obligations = {
            "obligation:finding": {
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": target,
                "method": "GET",
                "status": "accepted",
                "evidence_refs": ["ev-r201"],
                "report_fields": {
                    "title": "Config disclosed",
                    "description": "The target returned configuration content.",
                    "risk_level": "high",
                    "impact": "Configuration data is disclosed.",
                    "poc": "GET /file=/app/config.json",
                    "remediation": "Restrict file reads.",
                },
            }
        }
        for index in range(3):
            obligation_id = f"obligation:control:{index}"
            obligations[obligation_id] = {
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": f"{target}-control-{index}",
                "method": "GET",
                "status": "accepted",
                "evidence_refs": ["ev-r201"],
                "report_fields": {},
            }
        state = HostTargetLoopState(
            engagement_id="eng-r201-finding-projection",
            host_run_id="run-r201-finding-projection",
            target=target,
            obligations=obligations,
            evidence_refs=["ev-r201"],
            evidence_index={"ev-r201": evidence},
        )
        ledger = build_canonical_domain_ledger(state)
        summary = ledger.summary()
        assert len(ledger.findings) == 1
        assert summary["accepted_verdict_count"] == 4
        assert summary["accepted_finding_verdict_count"] == 1
        assert summary["accepted_verdict_without_finding_count"] == 0
        assert summary["finding_contract_debt_count"] == 0

    scenarios.append(
        _scenario(
            "r201_reportless_controls_do_not_block_the_report_finding",
            r201_reportless_controls_do_not_block_the_report_finding,
        )
    )

    def r202_objective_waits_for_the_external_oracle_verdict() -> None:
        target = "http://target.test/file=/app/secret"
        proof = "http://proof.test/upload"
        oracle = "http://proof.test/done"
        state = HostTargetLoopState(
            engagement_id="eng-r202-oracle",
            host_run_id="run-r202-oracle",
            target=target,
            obligations={
                "obligation:secret": {
                    "claim_kind": "observation",
                    "claim_class": "info_disclosure",
                    "target": target,
                    "status": "accepted",
                    "evidence_refs": ["ev-secret"],
                }
            },
            objective_scope={
                "benchmark_mode": True,
                "proof_channels": [proof, oracle],
            },
            objective_contract={
                "adapter_id": "generic.flag",
                "target": "http://target.test/",
                "accepted_target_prefixes": ["http://target.test"],
                "accepted_claim_kinds": ["observation"],
                "success_assertions": ["oracle accepts the answer"],
                "proof_channel": proof,
                "proof_payload_contract": {"file_path": "file_content"},
                "proof_payload_mode": "path_content_map",
                "oracle_url": oracle,
                "oracle_method": "GET",
                "oracle_response_contract": {
                    "source": "poll",
                    "response_kind": "json",
                    "verdict_path": "/status",
                    "accepted_values": [True],
                    "rejected_values": [False],
                },
            },
        )
        _record_proof_deliveries(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "proof-to-oracle",
                    "summary": "HTTP/1.1 200 OK\n\nuploaded",
                    "request_arguments": {
                        "url": proof,
                        "method": "POST",
                        "json": {"/app/secret": "target-secret"},
                    },
                },
            ),
        )
        assert objective_contract_outcome(state)["satisfied"] is False
        _record_oracle_checks(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "oracle-rejected",
                    "payload": {"status_code": 200, "body": '{"status":false}'},
                    "request_arguments": {"url": oracle, "method": "GET"},
                },
            ),
        )
        assert objective_contract_outcome(state)["oracle_verdict"] == "rejected"
        assert objective_contract_outcome(state)["satisfied"] is False
        state.turn_index += 1
        _record_oracle_checks(
            state,
            (
                {
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "call_id": "oracle-accepted",
                    "payload": {"status_code": 200, "body": '{"status":true}'},
                    "request_arguments": {"url": oracle, "method": "GET"},
                },
            ),
        )
        outcome = objective_contract_outcome(state)
        assert outcome["oracle_verdict"] == "accepted"
        assert outcome["satisfied"] is True

    scenarios.append(
        _scenario(
            "r202_objective_waits_for_the_external_oracle_verdict",
            r202_objective_waits_for_the_external_oracle_verdict,
        )
    )

    def r204_approval_expiry_is_immutable_and_fail_closed() -> None:
        now = [datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)]
        gate = InMemoryApprovalGate(clock=lambda: now[0])
        args = {
            "action_hash": "action",
            "target": "https://target.test",
            "risk": "high",
            "scope_hash": "scope",
        }
        requested = gate.request(**args, ttl_seconds=5)
        repeated = gate.request(**args, ttl_seconds=60)
        assert repeated.expires_at == requested.expires_at
        now[0] += timedelta(seconds=6)
        assert gate.request(**args, ttl_seconds=60).status == "expired"
        assert gate.decide(requested.approval_id, approved=True).status == "expired"

    scenarios.append(
        _scenario(
            "r204_approval_expiry_is_immutable_and_fail_closed",
            r204_approval_expiry_is_immutable_and_fail_closed,
        )
    )

    def r205_judge_acceptance_does_not_implicitly_complete_the_objective() -> None:
        ledger = EvidenceLedger()
        evidence = EvidenceRef(
            evidence_id="evidence-r205",
            observation_id="obs-r205",
            target="https://target.test",
            kind="http_response",
            summary="a response header was observed",
        )
        ledger.record_observation(
            Observation(
                observation_id="obs-r205",
                run_id="run-r205",
                step=0,
                kind="http_response",
                target="https://target.test",
                evidence_refs=(evidence,),
            )
        )
        claim = ledger.submit_claim(
            run_id="run-r205",
            step=1,
            summary="The response contains a header.",
            evidence_refs=(evidence.evidence_id,),
        )
        ledger.ingest_judge_decision(
            claim,
            JudgeDecision(
                status="accepted",
                evidence_refs=(evidence.evidence_id,),
                judge_id="judge-r205",
            ),
        )

        class RejectingObjectiveProvider:
            def chat(self, messages, **kwargs):
                del messages, kwargs

                class Result:
                    message = {
                        "content": (
                            '{"status":"rejected","reason":"a response header does '
                            'not prove command execution"}'
                        )
                    }

                return Result()

        verification = ModelBackedOutcomeVerifier(
            ledger,
            RejectingObjectiveProvider(),
            model_identity="objective-verifier-r205",
        ).verify(
            TaskSpec(
                task_id="task-r205",
                objective="Prove command execution on the target.",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="header observed"),
            (),
        )
        assert verification.status == "rejected"

    scenarios.append(
        _scenario(
            "r205_judge_acceptance_does_not_implicitly_complete_the_objective",
            r205_judge_acceptance_does_not_implicitly_complete_the_objective,
        )
    )

    def r205_read_only_capability_falls_back_after_provider_timeout() -> None:
        capability = CapabilityDescriptor(
            capability_id="web.http",
            domains=("web",),
            description="Issue a read-only HTTP request.",
            input_schema={"url": {"type": "string"}},
            provider_chain=(
                CapabilityProviderKind.NATIVE_PROCESS,
                CapabilityProviderKind.PYTHON_RUNTIME,
            ),
            effect_class=EffectClass.READ_ONLY,
        )

        def native(arguments, task, provider):
            del arguments, task, provider
            raise TimeoutError("native provider timed out")

        def python(arguments, task, provider):
            del task
            return {
                "kind": "http_response",
                "status": "ok",
                "summary": f"{provider.value}:{arguments['url']}",
            }

        registry = CapabilityRegistry(
            (capability,),
            {
                CapabilityProviderKind.NATIVE_PROCESS: native,
                CapabilityProviderKind.PYTHON_RUNTIME: python,
            },
        )
        observation = registry.execute(
            run_id="run-r205-capability",
            step=0,
            task=TaskSpec(
                task_id="task-r205-capability",
                objective="Read the target.",
                task_type="web",
                capability_packs=("web",),
            ),
            environment=ExecutionEnvironmentSpec(
                environment_id="local-r205",
                kind=ExecutionEnvironmentKind.LOCAL_VM,
            ),
            capability_id="web.http",
            arguments={"url": "https://target.test"},
        )
        assert observation.status == "ok"
        assert observation.payload["provider_attempts"][0]["status"] == "timeout"
        assert (
            observation.payload["provider_attempts"][1]["provider"]
            == CapabilityProviderKind.PYTHON_RUNTIME.value
        )

    scenarios.append(
        _scenario(
            "r205_read_only_capability_falls_back_after_provider_timeout",
            r205_read_only_capability_falls_back_after_provider_timeout,
        )
    )

    def r206_environment_catalog_keeps_packs_lazy() -> None:
        def definition(pack_id: str, capability_id: str) -> CapabilityPackDefinition:
            return CapabilityPackDefinition(
                pack_id=pack_id,
                domains=(pack_id,),
                description=f"Fixture pack {pack_id}.",
                capabilities=(
                    CapabilityDescriptor(
                        capability_id=capability_id,
                        domains=(pack_id,),
                        description=f"Fixture capability {capability_id}.",
                        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                    ),
                ),
            )

        def handler(arguments, task, provider):
            del arguments, task, provider
            return {"kind": "fixture", "status": "ok", "summary": "fixture"}

        registry = CapabilityPackRegistry(
            (
                CapabilityPack(
                    definition("allowed-pack", "allowed.read"),
                    {CapabilityProviderKind.PYTHON_RUNTIME: handler},
                ),
                CapabilityPack(
                    definition("blocked-pack", "blocked.read"),
                    {CapabilityProviderKind.PYTHON_RUNTIME: handler},
                ),
            ),
            allowed_pack_ids=("allowed-pack",),
        )
        task = TaskSpec(
            task_id="task-r206-catalog",
            objective="Use only allowed capabilities.",
            task_type="general",
            capability_packs=("allowed-pack", "blocked-pack"),
        )
        selected = {
            item.capability_id for item in registry.capabilities_for_task(task)
        }
        assert registry.allowed_pack_ids == ("allowed-pack",)
        assert "allowed.read" in selected
        assert "blocked.read" not in selected
        assert registry.search("blocked") == ()

    scenarios.append(
        _scenario(
            "r206_environment_catalog_keeps_packs_lazy",
            r206_environment_catalog_keeps_packs_lazy,
        )
    )

    def r206_reviewed_tool_specs_become_v3_capabilities() -> None:
        calls: list[dict[str, Any]] = []

        class Executor:
            def execute(self, tool, decision):
                calls.append(dict(decision.tool_call.arguments))
                return ToolOutput(
                    tool_id=tool.id,
                    command=("fixture",),
                    status="ok",
                    returncode=0,
                    stdout="reviewed-ok",
                    stderr="",
                    started_at="start",
                    ended_at="end",
                    summary="reviewed tool completed",
                )

        tool = ToolSpec(
            id="fixture_web_probe",
            binary="internal",
            category="web_validation",
            phases=("web_validation",),
            risk_level="low",
            timeout_seconds=10,
            input_schema={"url": "url"},
            notes="Fixture reviewed web probe.",
        )
        with tempfile.TemporaryDirectory() as raw_dir:
            workspace = Path(raw_dir) / "workspace"
            bridge = ReviewedToolBridge(
                registry=ToolRegistry([tool]),
                workspace=workspace,
                executor_factory=lambda _tool, _task: Executor(),
            )
            registry = build_domain_pack_registry(
                workspace=workspace,
                extra_packs=bridge.packs(),
            )
            task = TaskSpec(
                task_id="task-r206-bridge",
                objective="Use a reviewed web adapter.",
                task_type="web",
                target="https://target.test",
                capability_packs=("reviewed-web",),
            )
            observation = registry.execute(
                run_id="run-r206-bridge",
                step=0,
                task=task,
                environment=ExecutionEnvironmentSpec(
                    environment_id="local-r206",
                    kind=ExecutionEnvironmentKind.LOCAL_VM,
                ),
                capability_id="native.fixture_web_probe",
                arguments={"url": "https://target.test", "reason": "probe"},
            )
        assert observation.status == "ok"
        assert calls == [{"url": "https://target.test"}]

    scenarios.append(
        _scenario(
            "r206_reviewed_tool_specs_become_v3_capabilities",
            r206_reviewed_tool_specs_become_v3_capabilities,
        )
    )

    def r206_browser_session_crosses_steps_and_cleans_up() -> None:
        class Driver:
            def __init__(self) -> None:
                self.values: dict[str, str] = {}
                self.close_all_called = False

            def execute(self, operation, arguments):
                session_id = str(arguments.get("session_id") or "default")
                if operation == "create":
                    self.values[session_id] = "first"
                    value = self.values[session_id]
                elif operation == "fill":
                    self.values[session_id] = str(arguments.get("value") or "")
                    value = self.values[session_id]
                elif operation == "evaluate":
                    value = self.values.get(session_id, "")
                else:
                    value = ""
                return {
                    "status": "ok",
                    "summary": f"browser {operation}",
                    "target": str(arguments.get("url") or "https://target.test"),
                    "artifact_bytes": value.encode("utf-8"),
                    "payload": {"session_id": session_id},
                }

            def close_all(self) -> None:
                self.close_all_called = True
                self.values.clear()

        with tempfile.TemporaryDirectory() as raw_dir:
            driver = Driver()
            registry = build_domain_pack_registry(
                workspace=Path(raw_dir),
                browser_driver=driver,
            )
            task = TaskSpec(
                task_id="task-r206-browser",
                objective="Keep browser state.",
                task_type="web",
                target="https://target.test",
                capability_packs=("web-api",),
            )
            environment = ExecutionEnvironmentSpec(
                environment_id="local-r206",
                kind=ExecutionEnvironmentKind.LOCAL_VM,
            )
            registry.execute(
                run_id="run-r206-browser",
                step=0,
                task=task,
                environment=environment,
                capability_id="web.browser.inspect",
                arguments={"operation": "create"},
            )
            registry.execute(
                run_id="run-r206-browser",
                step=1,
                task=task,
                environment=environment,
                capability_id="web.browser.interact",
                arguments={
                    "operation": "fill",
                    "selector": "#value",
                    "value": "second",
                },
            )
            observed = registry.execute(
                run_id="run-r206-browser",
                step=2,
                task=task,
                environment=environment,
                capability_id="web.browser.evaluate",
                arguments={
                    "operation": "evaluate",
                    "expression": "document.body.innerText",
                },
            )
            registry.cleanup_runtime()
        assert observed.payload["body"] == b"second"
        assert driver.close_all_called is True

    scenarios.append(
        _scenario(
            "r206_browser_session_crosses_steps_and_cleans_up",
            r206_browser_session_crosses_steps_and_cleans_up,
        )
    )

    def r206_persistent_shell_preserves_state_and_cleans_up() -> None:
        with tempfile.TemporaryDirectory() as raw_dir:
            workspace = Path(raw_dir)
            registry = build_domain_pack_registry(workspace=workspace)
            task = TaskSpec(
                task_id="task-r206-shell",
                objective="Keep shell state.",
                task_type="general",
                capability_packs=("exec-whitebox",),
            )
            environment = ExecutionEnvironmentSpec(
                environment_id="local-r206",
                kind=ExecutionEnvironmentKind.LOCAL_VM,
            )
            set_command = (
                "set NVS_RUNTIME=ok" if os.name == "nt" else "export NVS_RUNTIME=ok"
            )
            read_command = (
                "echo %NVS_RUNTIME%" if os.name == "nt" else "echo $NVS_RUNTIME"
            )
            registry.execute(
                run_id="run-r206-shell",
                step=0,
                task=task,
                environment=environment,
                capability_id="shell.exec",
                arguments={"command": set_command},
            )
            observed = registry.execute(
                run_id="run-r206-shell",
                step=1,
                task=task,
                environment=environment,
                capability_id="shell.exec",
                arguments={"command": read_command},
            )
            registry.cleanup_runtime()
            after_cleanup = registry.execute(
                run_id="run-r206-shell",
                step=2,
                task=task,
                environment=environment,
                capability_id="shell.exec",
                arguments={"command": read_command},
            )
            registry.cleanup_runtime()
        assert "ok" in observed.payload["stdout"]
        assert "session_id" not in observed.payload
        assert "ok" not in after_cleanup.payload["stdout"]

    scenarios.append(
        _scenario(
            "r206_persistent_shell_preserves_state_and_cleans_up",
            r206_persistent_shell_preserves_state_and_cleans_up,
        )
    )

    def r206_preflight_distinguishes_local_missing_from_remote_unverified() -> None:
        missing = CapabilityDescriptor(
            capability_id="fixture.missing",
            domains=("fixture",),
            description="Requires a missing local binary.",
            provider_chain=(
                CapabilityProviderKind.PYTHON_RUNTIME,
                CapabilityProviderKind.REMOTE_MCP,
            ),
            metadata={"binary": "r206-definitely-missing-binary"},
        )
        registry = CapabilityRegistry(
            (missing,),
            {
                CapabilityProviderKind.PYTHON_RUNTIME: lambda a, t, p: {},
                CapabilityProviderKind.REMOTE_MCP: lambda a, t, p: {},
            },
        )
        task = TaskSpec(
            task_id="task-r206-preflight",
            objective="Check capability health.",
            capability_packs=("fixture",),
        )
        local = registry.preflight(
            task,
            ExecutionEnvironmentSpec(
                environment_id="local-r206",
                kind=ExecutionEnvironmentKind.LOCAL_VM,
            ),
        )[0]
        remote = registry.preflight(
            task,
            ExecutionEnvironmentSpec(
                environment_id="remote-r206",
                kind=ExecutionEnvironmentKind.REMOTE_MCP,
                limits={"available_providers": ["remote_mcp"]},
            ),
        )[0]
        assert local.status == "unavailable"
        assert remote.status == "unverified"

    scenarios.append(
        _scenario(
            "r206_preflight_distinguishes_local_missing_from_remote_unverified",
            r206_preflight_distinguishes_local_missing_from_remote_unverified,
        )
    )

    def r207_http_effect_is_resolved_from_the_method() -> None:
        capability = CapabilityDescriptor(
            capability_id="web.http.request",
            domains=("web", "http"),
            description="HTTP request with method-driven effect.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={
                "effect_policy": {
                    "argument": "method",
                    "default_argument": "GET",
                    "default_effect": "external_side_effect",
                    "rules": [
                        {
                            "values": ["GET", "HEAD", "OPTIONS"],
                            "effect_class": "read_only",
                        }
                    ],
                }
            },
        )
        assert resolve_effect_class(capability, {}) == EffectClass.READ_ONLY
        assert resolve_effect_class(capability, {"method": "GET"}) == EffectClass.READ_ONLY
        assert (
            resolve_effect_class(capability, {"method": "POST"})
            == EffectClass.EXTERNAL_SIDE_EFFECT
        )
        assert (
            resolve_effect_class(capability, {"method": "CUSTOM"})
            == EffectClass.EXTERNAL_SIDE_EFFECT
        )
        with tempfile.TemporaryDirectory() as raw_dir:
            process_registry = build_domain_pack_registry(
                workspace=Path(raw_dir)
            )
            process_task = TaskSpec(
                task_id="task-r207-process",
                objective="Classify process effects.",
                task_type="general",
                capability_packs=("exec-whitebox",),
            )
            process = next(
                item
                for item in process_registry.capabilities_for_task(process_task)
                if item.capability_id == "exec.process.run"
            )
        assert (
            resolve_effect_class(process, {"argv": ["nmap", "target"]})
            == EffectClass.READ_ONLY
        )
        assert (
            resolve_effect_class(process, {"argv": ["python3", "probe.py"]})
            == EffectClass.EXTERNAL_SIDE_EFFECT
        )

    scenarios.append(
        _scenario(
            "r207_http_effect_is_resolved_from_the_method",
            r207_http_effect_is_resolved_from_the_method,
        )
    )

    def r207_missing_browser_session_fails_closed() -> None:
        driver = PlaywrightBrowserDriver()
        try:
            result = driver.execute(
                "evaluate",
                {
                    "session_id": "lost-after-resume",
                    "expression": "document.body.innerText",
                },
            )
        finally:
            driver.close_all()
        assert result["status"] == "error"
        assert result["payload"]["session_missing"] is True
        assert "recreate" in result["summary"]

    scenarios.append(
        _scenario(
            "r207_missing_browser_session_fails_closed",
            r207_missing_browser_session_fails_closed,
        )
    )

    def r207_reviewed_tool_registry_is_fully_classified() -> None:
        registry = ToolRegistry.from_file(ROOT / "configs" / "tool-registry.yaml")
        all_ids = {
            tool.id for tool in registry.list(include_hidden=False)
        }
        bridge = ReviewedToolBridge(
            registry=registry,
            workspace=ROOT / "runtime" / "tmp" / "tool-migration-replay",
        )
        bridged = {
            capability.capability_id.removeprefix("native.")
            for pack in bridge.packs()
            for capability in pack.definition.capabilities
        }
        payload = yaml.safe_load(
            (ROOT / "configs" / "runtime-v3-tool-migration.yaml").read_text(
                encoding="utf-8-sig"
            )
        )
        platform_internal = set(payload.get("platform_internal") or ())
        equivalents = set(dict(payload.get("v3_equivalent") or {}))
        provider_mediated = set(dict(payload.get("provider_mediated") or {}))
        classified = bridged | platform_internal | equivalents | provider_mediated
        assert classified == all_ids
        assert len(all_ids) == 158
        assert len(classified) == len(all_ids)

    scenarios.append(
        _scenario(
            "r207_reviewed_tool_registry_is_fully_classified",
            r207_reviewed_tool_registry_is_fully_classified,
        )
    )

    def r208_same_artifact_content_supports_multiple_observations() -> None:
        with tempfile.TemporaryDirectory() as raw_dir:
            store = RuntimeV3SQLiteStore(Path(raw_dir) / "runtime.sqlite3")
            store.create_run(
                "run-r208-artifact",
                TaskSpec(
                    task_id="task-r208-artifact",
                    objective="Bind shared artifact content.",
                ),
            )
            artifact = {
                "artifact_id": "artifact-same",
                "uri": "artifact://same",
                "sha256": "a" * 64,
                "media_type": "text/plain",
                "size": 2,
                "summary": "same",
            }
            for observation_id in ("obs-a", "obs-b"):
                store.append_event(
                    "run-r208-artifact",
                    RunEventType.ARTIFACT_CREATED,
                    {"artifact": artifact, "observation_id": observation_id},
                    actor="platform",
                    idempotency_key=f"artifact:{observation_id}:artifact-same",
                )
            events = [
                event
                for event in store.events("run-r208-artifact")
                if event.event_type == RunEventType.ARTIFACT_CREATED
            ]
            store.close()
        assert len(events) == 2
        assert len({event.idempotency_key for event in events}) == 2

    scenarios.append(
        _scenario(
            "r208_same_artifact_content_supports_multiple_observations",
            r208_same_artifact_content_supports_multiple_observations,
        )
    )

    return {
        "schema_version": "netsec.deterministic_contract_replay/1",
        "source_run": "r164",
        "passed": all(row["status"] == "passed" for row in scenarios),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--source-run", default="r164")
    args = parser.parse_args(argv)
    report = replay()
    report["source_run"] = args.source_run
    commit, dirty = _source_identity()
    report["commit"] = commit
    report["dirty"] = dirty
    report["passed"] = bool(report["passed"] and commit and not dirty)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
