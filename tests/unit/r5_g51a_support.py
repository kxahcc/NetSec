from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import (  # noqa: E402
    EvidenceLedger,
    InProcessDelegationPort,
    RuntimeV3HarnessRegistry,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_cli.headless import ProviderBundle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    EvidenceRef,
    EvaluatorFeedback,
    RunEventType,
    VerificationResult,
)


class MeteredQueueModel:
    """Deterministic scripted model with explicit cache/usage samples."""

    def __init__(
        self,
        actions: Sequence[AgentAction],
        *,
        provider: str = "fixture-provider",
        model: str = "fixture-model",
        prompt_tokens: int = 10_000,
        steady_cached: int = 9_500,
        completion_tokens: int = 320,
        estimated_cost_usd: float = 0.0012,
    ) -> None:
        self.actions = list(actions)
        self.provider = provider
        self.model = model
        self.prompt_tokens = prompt_tokens
        self.steady_cached = steady_cached
        self.completion_tokens = completion_tokens
        self.estimated_cost_usd = estimated_cost_usd
        self.calls = 0
        self.contexts: list[Any] = []
        self.last_usage: dict[str, Any] = {}

    def _meter(self) -> None:
        cached = 0 if self.calls == 0 else self.steady_cached
        self.last_usage = {
            "provider": self.provider,
            "model": self.model,
            "prompt_tokens": self.prompt_tokens,
            "cached_prompt_tokens": cached,
            "uncached_prompt_tokens": self.prompt_tokens - cached,
            "completion_tokens": self.completion_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "cache_telemetry_reported": True,
        }

    def decide(self, context: Any, capabilities: Any) -> AgentAction:
        del capabilities
        self.contexts.append(context)
        self._meter()
        self.calls += 1
        if self.actions:
            return self.actions.pop(0)
        return AgentAction(kind=ActionKind.FINISH, finish_reason="fixture actions exhausted")


class ExhaustedReflectModel(MeteredQueueModel):
    """Always reflects so a bounded delegation exhausts its step budget."""

    def __init__(self) -> None:
        super().__init__(())

    def decide(self, context: Any, capabilities: Any) -> AgentAction:
        self.contexts.append(context)
        self._meter()
        self.calls += 1
        return AgentAction(
            kind=ActionKind.REFLECT,
            reflection="bounded specialist still requires more steps",
        )


class RequiredEvidenceVerifier:
    def __init__(self, required_evidence_ids: Sequence[str]) -> None:
        self.required = tuple(dict.fromkeys(str(item) for item in required_evidence_ids))
        self.last_usage: dict[str, Any] = {}

    def verify(self, task: Any, action: Any, observations: Sequence[Any]) -> VerificationResult:
        del task, action
        evidence_refs = tuple(
            dict.fromkeys(
                evidence.evidence_id
                for observation in observations
                for evidence in observation.evidence_refs
                if evidence.evidence_id
            )
        )
        missing = tuple(item for item in self.required if item not in evidence_refs)
        if missing:
            return VerificationResult(
                status="pending",
                message="missing required cross-domain evidence: " + ", ".join(missing),
                evidence_refs=evidence_refs,
            )
        return VerificationResult(
            status="accepted",
            message="all cross-domain evidence is bound",
            evidence_refs=evidence_refs,
        )


def evidence_bundle(
    evidence_id: str,
    *,
    kind: str,
    target: str,
    summary: str,
    artifact: bool = True,
) -> tuple[ArtifactRef | None, EvidenceRef]:
    artifact_ref: ArtifactRef | None = None
    if artifact:
        artifact_ref = ArtifactRef(
            artifact_id=f"artifact-{evidence_id}",
            uri=f"artifact://g51a/{evidence_id}.txt",
            sha256=hashlib.sha256(evidence_id.encode("utf-8")).hexdigest(),
            media_type="text/plain",
            summary=summary,
        )
    evidence = EvidenceRef(
        evidence_id=evidence_id,
        observation_id=f"obs-{evidence_id}",
        artifact=artifact_ref,
        target=target,
        kind=kind,
        summary=summary,
    )
    return artifact_ref, evidence


def trace_signature(
    *,
    run_id: str,
    store: RuntimeV3SQLiteStore,
) -> dict[str, Any]:
    view = RuntimeV3ViewModelProjector().project(run_id, store)
    payload = view.model_dump(mode="json")
    events = store.events(run_id)
    roles = sorted(
        {
            str(event.payload.get("role") or "")
            for event in events
            if event.event_type is RunEventType.AGENT_INSTANCE_STARTED
            and event.payload.get("role")
        }
    )
    delegation_statuses = sorted(
        str((event.payload.get("observation") or {}).get("payload", {}).get("delegation_status") or "")
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and (event.payload.get("observation") or {}).get("kind") == "delegation_result"
    )
    return {
        "status": payload["summary"]["status"],
        "terminal_reason": payload["summary"]["terminal_reason"],
        "actions": [(item["kind"], item["status"]) for item in payload["actions"]],
        "observations": [item["kind"] for item in payload["observations"]],
        "evidence_ids": sorted(item["evidence_id"] for item in payload["evidence"]),
        "artifact_ids": sorted(item["artifact_id"] for item in payload["artifacts"]),
        "agent_roles": roles,
        "delegation_statuses": delegation_statuses,
        "report_status": payload["report"]["status"],
    }


class SequenceEvaluator:
    def __init__(self, statuses: Sequence[str]) -> None:
        self.statuses = list(statuses)
        self.calls: list[str] = []

    def submit(self, task: Any, action: Any, observations: Any) -> EvaluatorFeedback:
        del task, observations
        self.calls.append(str(action.solution))
        status = self.statuses.pop(0)
        return EvaluatorFeedback(
            status=status,
            message=f"official evaluator returned {status} for attempt {len(self.calls)}",
            submission_id=f"official-submission-{len(self.calls)}",
            score=1.0 if status == "accepted" else 0.0,
        )


class NoTools:
    def execute(self, run_id: Any, step: Any, action: Any, task: Any) -> Any:
        del run_id, step, action, task
        raise AssertionError("tool execution is not configured in this fixture")


def write_competition_fixture(tmp_path: Path, *, run_id: str) -> Path:
    attachment = tmp_path / "files" / "brief.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("bounded competition brief", encoding="utf-8")
    reports = tmp_path / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "competition-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "competition-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )
    (tmp_path / "secrets.env").write_text(
        "G51A_API_KEY=secret-g51a-bundle-marker\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": run_id,
        "task": {
            "adapter_id": f"adapter-{run_id}",
            "task_type": "benchmark",
            "objective": "Template objective replaced by the manifest prompt.",
            "target": "https://template.invalid",
            "outcome_contract": {
                "outcome_id": f"outcome-{run_id}",
                "kind": "benchmark",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": f"evaluator-{run_id}",
                "submission": {"url": "https://oracle.test/submit"},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {"type": "scripted", "actions": []},
        "secret_env": "secrets.env",
        "limits": {"max_steps": 8, "wall_time_seconds": 30},
    }
    (tmp_path / "challenge.yaml").write_text(
        yaml.safe_dump(challenge, sort_keys=True),
        encoding="utf-8",
    )
    manifest = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": run_id,
        "prompt": "Solve the cross-domain challenge and submit the official answer.",
        "target": "https://competition.test/challenge",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "files/brief.txt",
            "reports/competition-writeup.zh-CN.md",
            "reports/competition-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
    }
    task_path = tmp_path / "competition.yaml"
    task_path.write_text(yaml.safe_dump(manifest, sort_keys=True), encoding="utf-8")
    return task_path


def delegation_bundle(
    provider: Any,
    *,
    root_model: Any,
    child_models: Mapping[str, Any],
    evaluator: Any,
) -> ProviderBundle:
    domain_agents = default_runtime_v3_domain_agents()
    default_harness = default_runtime_v3_harness_registry()
    registry = RuntimeV3HarnessRegistry(
        presets=default_harness.presets,
        domain_agents=domain_agents,
    )
    ledger = EvidenceLedger()
    memory = provider.get("_memory_port")
    delegation = InProcessDelegationPort(
        model=root_model,
        tools=NoTools(),
        capabilities=(),
        domain_agents=domain_agents,
        harness_registry=registry,
        evidence_ledger=ledger,
        memory=memory,
        model_for_role=lambda role: child_models[role],
    )
    return ProviderBundle(
        model=root_model,
        tools=NoTools(),
        capabilities=(),
        evaluator=evaluator,
        evidence_ledger=ledger,
        delegation_port=delegation,
        memory=memory,
    )
