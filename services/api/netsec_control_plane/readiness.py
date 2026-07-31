from __future__ import annotations

import shutil
import sys
import importlib.util
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_knowledge_service import KNOWLEDGE_SQL_SCHEMA_VERSION
from netsec_v2_contracts import AgentEvent, Asset, HostRunRecord

from .agent_actions import collect_agent_action_candidates
from .host_evidence import collect_host_run_evidence_sync_records
from .model_config import RoleModelProviderStatus, ModelProviderStatus
from .server import LOOPBACK_HOSTS, ServerSettings
from .stage2_readiness import stage2_ready_assets, stage2_web_coverage_missing_assets
from .store import EngagementRecord, WebAssessmentRecord

READINESS_SCHEMA_VERSION = "netsec.readiness/1"
ReadinessStatus = Literal["ok", "warn", "blocked", "pending"]


class ReadinessCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    title: str
    status: ReadinessStatus
    summary: str
    detail: str = ""
    remediation: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReadinessCategory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category_id: str
    title: str
    status: ReadinessStatus
    summary: str
    checks: tuple[ReadinessCheck, ...] = Field(default_factory=tuple)


class ReadinessInstallHint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str
    stage: str
    present: bool
    install_hint: str
    verify_command: str
    resolved_path: str | None = None


class ReadinessResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = READINESS_SCHEMA_VERSION
    engagement_id: str
    generated_at: datetime
    overall_status: ReadinessStatus
    ready_for_kali_execution: bool
    ready_for_stage2: bool
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | bool | str] = Field(default_factory=dict)
    categories: tuple[ReadinessCategory, ...] = Field(default_factory=tuple)
    install_hints: tuple[ReadinessInstallHint, ...] = Field(default_factory=tuple)


def build_readiness_summary(
    *,
    settings: ServerSettings,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    flow_state: Any,
    model_provider: ModelProviderStatus | None,
    model_provider_error: str | None,
    passive_tools: tuple[Any, ...],
    web_surface_tools: tuple[Any, ...],
    approved_skill_count: int,
    skill_draft_count: int,
    knowledge_source_count: int,
    knowledge_schema_status: dict[str, Any] | None = None,
    role_profiles: tuple[RoleModelProviderStatus, ...] = (),
    agent_tool_catalogs: tuple[Any, ...] = (),
) -> ReadinessResponse:
    """Build a read-only deployment and flow readiness summary.

    The summary intentionally does not mutate run state, append events, start
    tools, or inspect secrets. It only combines existing control-plane state
    with local binary presence checks.
    """

    flow = flow_state.model_dump(mode="json") if hasattr(flow_state, "model_dump") else dict(flow_state or {})
    tool_hints = _build_install_hints(passive_tools=passive_tools, web_surface_tools=web_surface_tools)
    host_tool_hints = tuple(
        _host_tool_hint(tool)
        for tool in ("rustscan", "fscan", "masscan", "whatweb", "msfconsole")
    )
    install_hints = (*tool_hints, *host_tool_hints)
    missing_tools = tuple(hint.tool for hint in install_hints if not hint.present)
    missing_core_tools = tuple(tool for tool in ("pd-httpx", "nmap") if tool in missing_tools)
    syncs = collect_host_run_evidence_sync_records(events)
    synced_run_ids = {sync.run_id for sync in syncs}
    completed_runs = tuple(run for run in host_runs if run.status.value in {"succeeded", "failed", "cancelled"})
    completed_unsynced_runs = tuple(run for run in completed_runs if run.run_id not in synced_run_ids)
    prepared_runs = tuple(run for run in host_runs if run.status.value == "prepared")
    running_runs = tuple(run for run in host_runs if run.status.value == "running")
    approved_assets = tuple(asset for asset in assets if asset.status.value == "approved")
    candidate_assets = tuple(asset for asset in assets if asset.status.value == "candidate")
    assessed_asset_ids = set(assessment.asset_ids) if assessment else set()
    approved_assessed = stage2_ready_assets(approved_assets, assessment)
    approved_unassessed = stage2_web_coverage_missing_assets(approved_assets, assessment)
    evidence_ref_count = len(assessment.evidence_refs) if assessment else 0
    host_evidence_ref_count = sum(sync.evidence_ref_count for sync in syncs)
    model_configured = bool(model_provider and model_provider.configured)
    role_ready_count = sum(1 for profile in role_profiles if profile.configured)
    role_count = len(role_profiles)
    safe_bind = settings.host in LOOPBACK_HOSTS or settings.auth_enabled
    hybrid_retrieval_ready = _python_package_available("sklearn")
    knowledge_schema_check = _knowledge_schema_status(knowledge_schema_status)
    agent_tool_catalog_check = _agent_tool_catalog_status(agent_tool_catalogs)
    agent_actions = collect_agent_action_candidates(events)
    open_agent_actions = tuple(
        action for action in agent_actions if action.status.value in {"proposed", "awaiting_user", "ready_for_retry"}
    )
    awaiting_user_actions = tuple(action for action in open_agent_actions if action.status.value == "awaiting_user")
    ready_retry_actions = tuple(action for action in open_agent_actions if action.status.value == "ready_for_retry")
    runtime_worker_actions = tuple(
        action for action in agent_actions if (action.source_plan_id or "").startswith("runtime-task:")
    )
    open_runtime_worker_actions = tuple(
        action for action in runtime_worker_actions if action.status.value in {"proposed", "awaiting_user", "ready_for_retry"}
    )
    worker_pool_runners = _worker_pool_runner_status(events)
    latest_dispatch_decision = _latest_runtime_dispatch_decision(events)

    categories = (
        _category(
            "control_plane",
            "Control plane safety",
            (
                _check(
                    "bind_policy",
                    "Loopback/auth bind policy",
                    "ok" if safe_bind else "blocked",
                    (
                        f"API is bound to {settings.host}:{settings.port}; auth is "
                        f"{'enabled' if settings.auth_enabled else 'disabled'}."
                    ),
                    remediation="Bind to 127.0.0.1 for local Kali use, or enable authentication before non-loopback access.",
                    metadata={
                        "host": settings.host,
                        "port": settings.port,
                        "auth_enabled": settings.auth_enabled,
                    },
                ),
                _check(
                    "database_persistence",
                    "Control-plane persistence",
                    "ok" if settings.database_url else "warn",
                    (
                        "Persistent SQL store is configured."
                        if settings.database_url
                        else "In-memory store is active; restart recovery needs a database URL."
                    ),
                    remediation=(
                        "Use --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 for alpha restart tests; "
                        "move to PostgreSQL/pgvector for production Knowledge later."
                    ),
                    metadata={"database_configured": bool(settings.database_url)},
                ),
            ),
        ),
        _category(
            "model_provider",
            "Model provider",
            (
                _check(
                    "model_config",
                    "Provider and key readiness",
                    "blocked" if model_provider_error else ("ok" if model_configured else "warn"),
                    _model_summary(model_provider=model_provider, error=model_provider_error),
                    remediation=(
                        "Fix the local model-provider config file."
                        if model_provider_error
                        else "Configure provider/model/base URL/API path/auth env/key from the Web console before real Host runs."
                    ),
                    metadata={
                        "provider": model_provider.provider if model_provider else "invalid",
                        "backend": model_provider.backend if model_provider else "invalid",
                        "resolved_backend": model_provider.resolved_backend if model_provider else "invalid",
                        "model": model_provider.model if model_provider else "invalid",
                        "configured": model_configured,
                        "secret_configured_by": model_provider.secret_configured_by if model_provider else "",
                    },
                ),
                _check(
                    "role_model_profiles",
                    "Role model profiles",
                    "ok" if role_profiles and role_ready_count == role_count else ("warn" if role_profiles else "pending"),
                    (
                        f"{role_ready_count}/{role_count} role model profile(s) have a configured primary or fallback route."
                        if role_profiles
                        else "Role-level model profiles are not available in this readiness run."
                    ),
                    remediation="Configure role-level provider/model/budget/fallback policies from the Web console before multi-Agent beta runs.",
                    metadata={
                        "role_count": role_count,
                        "role_ready_count": role_ready_count,
                        "roles": [
                            {
                                "role": profile.role,
                                "provider": profile.provider,
                                "model": profile.model,
                                "configured": profile.configured,
                                "selected_route": profile.selected_route,
                                "fallback_configured_count": profile.fallback_configured_count,
                                "per_run_token_budget": profile.per_run_token_budget,
                                "max_tool_calls": profile.max_tool_calls,
                            }
                            for profile in role_profiles
                        ],
                    },
                ),
            ),
        ),
        _category(
            "kali_tools",
            "Kali toolchain",
            (
                _check(
                    "passive_tools",
                    "Passive discovery tools",
                    "ok" if _any_present(tool_hints, ("subfinder", "amass")) else "warn",
                    _tool_summary(tool_hints, ("subfinder", "amass")),
                    remediation="Install at least one passive discovery connector such as subfinder or amass for real domain discovery.",
                ),
                _check(
                    "web_surface_tools",
                    "Web surface tools",
                    "ok" if not missing_core_tools else "warn",
                    _tool_summary(tool_hints, ("pd-httpx", "tlsx", "wafw00f", "cdncheck", "katana", "nuclei", "naabu", "nmap")),
                    remediation="Install ProjectDiscovery/Kali Web tools before disabling dry-run for Web surface probing.",
                    metadata={"missing_core_tools": list(missing_core_tools)},
                ),
                _check(
                    "host_tools",
                    "Host-stage helper tools",
                    "ok" if _any_present(host_tool_hints, ("msfconsole", "whatweb", "rustscan", "fscan")) else "warn",
                    _tool_summary(host_tool_hints, ("rustscan", "fscan", "masscan", "whatweb", "msfconsole")),
                    remediation="Install Host-stage discovery/fingerprinting helpers before real Host Agent validation.",
                ),
            ),
        ),
        _category(
            "agent_tool_catalog",
            "Agent-visible tool catalog",
            (
                _check(
                    "tool_runtime_discovery",
                    "Tool Runtime discovery functions",
                    "ok" if agent_tool_catalog_check["bootstrap_tool_count"] else "warn",
                    agent_tool_catalog_check["bootstrap_summary"],
                    remediation="Expose tool_search/tool_detail/resource_read/prompt_get/online_search/tool_call before relying on dynamic native Tool Runtime routing.",
                    metadata=agent_tool_catalog_check["bootstrap_metadata"],
                ),
                _check(
                    "phase_tool_envelope",
                    "Phase-scoped callable tools",
                    "ok" if agent_tool_catalog_check["callable_tool_count"] else "warn",
                    agent_tool_catalog_check["callable_summary"],
                    remediation="Refresh configs/tool-registry.yaml, install missing Kali tools, or adjust the active Agent phase/safety envelope.",
                    metadata=agent_tool_catalog_check["callable_metadata"],
                ),
                _check(
                    "missing_agent_tools",
                    "Missing Agent-visible tools",
                    "warn" if agent_tool_catalog_check["missing_tool_count"] else "ok",
                    agent_tool_catalog_check["missing_summary"],
                    remediation="Use the Agent Guidance tool catalog repair hints before real Kali execution.",
                    metadata=agent_tool_catalog_check["missing_metadata"],
                ),
            ),
        ),
        _category(
            "engagement_flow",
            "Two-stage engagement flow",
            (
                _check(
                    "scope_snapshot",
                    "Immutable scope snapshot",
                    "ok",
                    f"Scope snapshot {engagement.scope_snapshot.snapshot_id} protects {len(engagement.scope_snapshot.allowed_roots)} allowed root(s).",
                    metadata={"risk_mode": engagement.scope_snapshot.risk_mode.value},
                ),
                _check(
                    "asset_inventory",
                    "Asset discovery and approval",
                    "ok" if approved_assets else ("pending" if assets else "pending"),
                    f"{len(assets)} asset(s), {len(candidate_assets)} candidate, {len(approved_assets)} approved.",
                    remediation="Run passive discovery or ingest candidates, then approve only owned/in-scope assets.",
                ),
                _check(
                    "web_surface_coverage",
                    "Web/domain surface coverage",
                    "ok" if approved_assessed else ("pending" if approved_assets else "pending"),
                    (
                        f"{len(approved_assessed)} approved asset(s) are Stage2-ready; "
                        f"{len(approved_unassessed)} approved Web/domain asset(s) still need Stage 1 assessment."
                    ),
                    remediation="Run Web surface probe for approved Web/domain assets; explicit IP/service targets can proceed through direct Host review.",
                    metadata={
                        "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
                        "web_url_count": len(assessment.web_surface.urls) if assessment else 0,
                    },
                ),
                _check(
                    "stage2_handoff",
                    "Stage 2 handoff readiness",
                    "ok" if approved_assessed and model_configured else "pending",
                    (
                        "Approved Stage2-ready targets can prepare Host Agent runs."
                        if approved_assessed and model_configured
                        else "Stage 2 requires approved Stage2-ready assets and model provider readiness."
                    ),
                    remediation="Preview handoff, verify target/scope/model, then prepare isolated Host Agent runs.",
                ),
            ),
        ),
        _category(
            "knowledge_skills",
            "Knowledge and Skill substrate",
            (
                _check(
                    "knowledge_sources",
                    "Knowledge catalog",
                    "ok" if knowledge_source_count else "warn",
                    f"{knowledge_source_count} active or managed knowledge source(s) are visible to the gateway.",
                    remediation="Import or enable reviewed knowledge sources before relying on RAG-guided planning.",
                    metadata={"knowledge_source_count": knowledge_source_count},
                ),
                _check(
                    "knowledge_sql_schema",
                    "Knowledge SQL schema",
                    knowledge_schema_check["status"],
                    knowledge_schema_check["summary"],
                    remediation=knowledge_schema_check["remediation"],
                    metadata=knowledge_schema_check["metadata"],
                ),
                _check(
                    "hybrid_retrieval_dependency",
                    "Local hybrid retrieval dependency",
                    "ok" if hybrid_retrieval_ready else "warn",
                    (
                        "scikit-learn is available for TF-IDF semantic rerank."
                        if hybrid_retrieval_ready
                        else "scikit-learn is not importable; Knowledge Gateway falls back to lexical/metadata ranking."
                    ),
                    remediation="Run python -m pip install -r requirements.txt inside the Kali virtualenv.",
                    metadata={"package": "sklearn", "available": hybrid_retrieval_ready},
                ),
                _check(
                    "approved_skills",
                    "Approved Skill registry",
                    "ok" if approved_skill_count else "pending",
                    f"{approved_skill_count} approved Skill(s), {skill_draft_count} draft(s).",
                    remediation="Generate and approve Skills from successful paths so fresh runs can reuse audited experience.",
                    metadata={
                        "approved_skill_count": approved_skill_count,
                        "skill_draft_count": skill_draft_count,
                    },
                ),
                _check(
                    "skill_drafts",
                    "Skill draft pipeline",
                    "ok" if skill_draft_count else "pending",
                    f"{skill_draft_count} Skill draft(s) are awaiting or available for review.",
                    remediation="Run real evidence-backed probes or Host runs, then review generated Skill drafts.",
                ),
            ),
        ),
        _category(
            "agent_actions",
            "Agent action queue",
            (
                _check(
                    "open_agent_actions",
                    "Open repair, approval and retry actions",
                    "warn" if open_agent_actions else "ok",
                    (
                        f"{len(open_agent_actions)} open Agent Action candidate(s): "
                        f"{len(awaiting_user_actions)} awaiting user, {len(ready_retry_actions)} ready for retry."
                        if open_agent_actions
                        else "No open Agent Action candidates are currently blocking the operator workflow."
                    ),
                    remediation="Open Agent Actions in the Operator Console, then approve/reject/complete or run the explicit retry path.",
                    metadata={
                        "open_action_ids": [action.action_id for action in open_agent_actions[:8]],
                        "awaiting_user_count": len(awaiting_user_actions),
                        "ready_for_retry_count": len(ready_retry_actions),
                    },
                ),
                _check(
                    "runtime_worker_action_queue",
                    "Runtime worker blocker actions",
                    "warn" if open_runtime_worker_actions else "ok",
                    (
                        f"{len(open_runtime_worker_actions)} runtime worker action(s) remain open."
                        if open_runtime_worker_actions
                        else "No runtime worker report is currently projected into an open action."
                    ),
                    remediation="Resolve runtime worker blockers, then create a runtime retry/fork from the Action Queue when appropriate.",
                    metadata={
                        "runtime_worker_action_count": len(runtime_worker_actions),
                        "open_runtime_worker_action_ids": [action.action_id for action in open_runtime_worker_actions[:8]],
                    },
                ),
            ),
        ),
        _category(
            "worker_pool_runners",
            "Worker pool runners",
            (
                _check(
                    "runner_heartbeat_visibility",
                    "External runner heartbeat visibility",
                    "ok" if worker_pool_runners["runner_count"] else "pending",
                    (
                        f"{worker_pool_runners['runner_count']} worker-pool runner(s) have reported heartbeat events."
                        if worker_pool_runners["runner_count"]
                        else "No external worker-pool runner heartbeat has been observed yet."
                    ),
                    remediation=(
                        "Start python -m netsec_control_plane --worker-pool-run <ENGAGEMENT_ID> from Kali and verify External runners in the Web console."
                    ),
                    metadata=worker_pool_runners,
                ),
                _check(
                    "runner_online_state",
                    "Online runner state",
                    "ok"
                    if worker_pool_runners["online_runner_count"]
                    else ("warn" if worker_pool_runners["runner_count"] else "pending"),
                    (
                        f"{worker_pool_runners['online_runner_count']} online runner(s), "
                        f"{worker_pool_runners['stale_runner_count']} stale/stopped runner(s)."
                    ),
                    remediation="If all runners are stale or stopped, restart the Kali worker-pool runner or unpause Worker Pool Control.",
                    metadata={
                        "online_runner_ids": worker_pool_runners["online_runner_ids"],
                        "stale_runner_ids": worker_pool_runners["stale_runner_ids"],
                    },
                ),
                _check(
                    "runner_error_state",
                    "Runner error state",
                    "warn" if worker_pool_runners["error_runner_count"] else "ok",
                    (
                        f"{worker_pool_runners['error_runner_count']} runner(s) reported error status."
                        if worker_pool_runners["error_runner_count"]
                        else "No runner heartbeat currently reports error status."
                    ),
                    remediation="Inspect the runner terminal/systemd journal and the latest worker-pool tick event before retrying.",
                    metadata={"error_runner_ids": worker_pool_runners["error_runner_ids"]},
                ),
            ),
        ),
        _category(
            "worker_pool_decision",
            "Worker pool dispatch decision",
            (
                _check(
                    "latest_dispatch_decision",
                    "Latest safe-worker dispatch decision",
                    _dispatch_decision_status(latest_dispatch_decision),
                    _dispatch_decision_summary(latest_dispatch_decision),
                    remediation=_dispatch_decision_remediation(latest_dispatch_decision),
                    metadata=_dispatch_decision_metadata(latest_dispatch_decision),
                ),
                _check(
                    "dispatch_missing_tools",
                    "Dispatch Tool Runtime repair cues",
                    "warn" if latest_dispatch_decision["missing_required_tool_ids"] else "ok",
                    (
                        f"{len(latest_dispatch_decision['missing_required_tool_ids'])} missing tool(s) were observed in the latest dispatch context: "
                        f"{', '.join(latest_dispatch_decision['missing_required_tool_ids'][:8])}."
                        if latest_dispatch_decision["missing_required_tool_ids"]
                        else "Latest dispatch decision does not report missing required Tool Runtime tools."
                    ),
                    remediation="Install or configure the missing native Kali tools, then rerun Agent Context preflight or Worker Pool tick.",
                    metadata={
                        "missing_required_tool_ids": latest_dispatch_decision["missing_required_tool_ids"],
                        "gated_tool_ids": latest_dispatch_decision["gated_tool_ids"],
                    },
                ),
                _check(
                    "dispatch_context_lanes",
                    "Dispatch Knowledge/Skill/Evidence context lanes",
                    "warn" if latest_dispatch_decision["deferred_lanes"] else "ok",
                    (
                        f"{len(latest_dispatch_decision['deferred_lanes'])} context lane(s) need review: "
                        f"{', '.join(latest_dispatch_decision['deferred_lanes'][:8])}."
                        if latest_dispatch_decision["deferred_lanes"]
                        else "Latest dispatch decision does not report deferred Knowledge/Skill/conversation lanes."
                    ),
                    remediation="Import/reindex Knowledge, approve matching Skills, or collect target-bound evidence before retrying deferred workers.",
                    metadata={
                        "deferred_lanes": latest_dispatch_decision["deferred_lanes"],
                        "blocker_categories": latest_dispatch_decision["blocker_categories"],
                        "recommended_action_types": latest_dispatch_decision["recommended_action_types"],
                    },
                ),
            ),
        ),
        _category(
            "evidence_recovery",
            "Evidence, recovery and reporting",
            (
                _check(
                    "evidence_refs",
                    "Target-bound evidence refs",
                    "ok" if evidence_ref_count + host_evidence_ref_count else "pending",
                    f"{evidence_ref_count} Stage 1 evidence ref(s), {host_evidence_ref_count} synced Host evidence ref(s).",
                    remediation="Prefer real safe probes and Host evidence syncs when moving beyond dry-run validation.",
                ),
                _check(
                    "host_recovery",
                    "Host run recovery surface",
                    "ok" if syncs else ("pending" if host_runs else "pending"),
                    (
                        f"{len(host_runs)} Host run(s), {len(prepared_runs)} prepared, {len(running_runs)} running, "
                        f"{len(syncs)} evidence sync package(s)."
                    ),
                    remediation="After Host run completion, sync evidence and inspect Run Recovery before branching/resuming.",
                    metadata={"completed_unsynced_run_count": len(completed_unsynced_runs)},
                ),
                _check(
                    "completed_sync_gap",
                    "Completed Host evidence sync gap",
                    "warn" if completed_unsynced_runs else "ok",
                    (
                        f"{len(completed_unsynced_runs)} completed Host run(s) do not have a synced evidence package."
                        if completed_unsynced_runs
                        else "No completed Host run is missing a synced evidence package."
                    ),
                    remediation="Use Sync evidence or inspect host_run.evidence_sync_failed/skipped audit events.",
                ),
            ),
        ),
    )

    blockers = tuple(check.summary for category in categories for check in category.checks if check.status == "blocked")
    warnings = tuple(check.summary for category in categories for check in category.checks if check.status == "warn")
    recommended_actions = _dedupe(
        [
            *(flow.get("recommended_actions") or []),
            *(
                check.remediation
                for category in categories
                for check in category.checks
                if check.status in {"warn", "blocked", "pending"} and check.remediation
            ),
        ]
    )[:10]
    ready_for_stage2 = bool(approved_assessed and model_configured)
    ready_for_kali_execution = bool(
        safe_bind
        and model_configured
        and not missing_core_tools
        and not latest_dispatch_decision["missing_required_tool_ids"]
        and latest_dispatch_decision["severity"] != "blocked"
    )
    overall_status: ReadinessStatus
    if blockers:
        overall_status = "blocked"
    elif warnings or not ready_for_kali_execution:
        overall_status = "warn"
    else:
        overall_status = "ok"

    return ReadinessResponse(
        engagement_id=engagement.engagement_id,
        generated_at=datetime.now(timezone.utc),
        overall_status=overall_status,
        ready_for_kali_execution=ready_for_kali_execution,
        ready_for_stage2=ready_for_stage2,
        blockers=blockers,
        warnings=warnings,
        recommended_actions=tuple(recommended_actions),
        metrics={
            "asset_count": len(assets),
            "approved_asset_count": len(approved_assets),
            "assessed_asset_count": len(assessed_asset_ids),
            "handoff_ready_asset_count": len(approved_assessed),
            "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
            "evidence_ref_count": evidence_ref_count + host_evidence_ref_count,
            "host_run_count": len(host_runs),
            "host_evidence_sync_count": len(syncs),
            "completed_unsynced_host_run_count": len(completed_unsynced_runs),
            "missing_tool_count": len(missing_tools),
            "missing_core_tool_count": len(missing_core_tools),
            "agent_tool_catalog_count": len(agent_tool_catalogs),
            "agent_tool_catalog_callable_count": int(agent_tool_catalog_check["callable_tool_count"]),
            "agent_tool_catalog_missing_count": int(agent_tool_catalog_check["missing_tool_count"]),
            "agent_action_count": len(agent_actions),
            "open_agent_action_count": len(open_agent_actions),
            "agent_action_awaiting_user_count": len(awaiting_user_actions),
            "agent_action_ready_for_retry_count": len(ready_retry_actions),
            "runtime_worker_action_count": len(runtime_worker_actions),
            "open_runtime_worker_action_count": len(open_runtime_worker_actions),
            "worker_pool_runner_count": int(worker_pool_runners["runner_count"]),
            "online_worker_pool_runner_count": int(worker_pool_runners["online_runner_count"]),
            "error_worker_pool_runner_count": int(worker_pool_runners["error_runner_count"]),
            "latest_dispatch_decision_severity": str(latest_dispatch_decision["severity"]),
            "latest_dispatch_decision_problem_count": int(latest_dispatch_decision["problem_count"]),
            "latest_dispatch_missing_tool_count": len(latest_dispatch_decision["missing_required_tool_ids"]),
            "latest_dispatch_deferred_lane_count": len(latest_dispatch_decision["deferred_lanes"]),
            "model_provider_configured": model_configured,
            "role_model_profile_count": role_count,
            "role_model_configured_count": role_ready_count,
            "knowledge_source_count": knowledge_source_count,
            "approved_skill_count": approved_skill_count,
            "skill_draft_count": skill_draft_count,
            "flow_phase": str(flow.get("current_phase", "unknown")),
        },
        categories=categories,
        install_hints=install_hints,
    )


def _worker_pool_runner_status(events: tuple[AgentEvent, ...], *, stale_after_seconds: int = 120) -> dict[str, Any]:
    latest_by_runner: dict[str, AgentEvent] = {}
    for event in events:
        if event.event_type != "agent_runtime.worker_pool_runner_heartbeat":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        runner_id = str(payload.get("runner_id") or "").strip()
        if runner_id:
            latest_by_runner[runner_id] = event
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for runner_id, event in latest_by_runner.items():
        payload = event.payload if isinstance(event.payload, dict) else {}
        status = str(payload.get("status") or "running")
        age = max(0.0, (now - event.created_at).total_seconds())
        online = age <= stale_after_seconds and status not in {"stopped", "error"}
        rows.append(
            {
                "runner_id": runner_id,
                "status": status,
                "online": online,
                "heartbeat_age_seconds": round(age, 3),
                "hostname": str(payload.get("hostname") or ""),
                "process_id": payload.get("process_id"),
                "tick_count": int(payload.get("tick_count") or 0),
                "executed_count": int(payload.get("executed_count") or 0),
                "skipped_count": int(payload.get("skipped_count") or 0),
                "last_tick_id": str(payload.get("last_tick_id") or ""),
                "last_loop_id": str(payload.get("last_loop_id") or ""),
                "message": str(payload.get("message") or ""),
                "last_seen_at": event.created_at.isoformat(),
            }
        )
    online_ids = [row["runner_id"] for row in rows if row["online"]]
    stale_ids = [row["runner_id"] for row in rows if not row["online"]]
    error_ids = [row["runner_id"] for row in rows if row["status"] == "error"]
    return {
        "runner_count": len(rows),
        "online_runner_count": len(online_ids),
        "stale_runner_count": len(stale_ids),
        "error_runner_count": len(error_ids),
        "online_runner_ids": online_ids[:8],
        "stale_runner_ids": stale_ids[:8],
        "error_runner_ids": error_ids[:8],
        "runners": sorted(rows, key=lambda row: str(row["last_seen_at"]), reverse=True)[:8],
        "stale_after_seconds": stale_after_seconds,
    }


def _latest_runtime_dispatch_decision(events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    for event in reversed(events):
        if event.event_type not in {"agent_runtime.dispatch_loop_completed", "agent_runtime.dispatch_completed"}:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        decision = payload.get("decision")
        if isinstance(decision, dict):
            return _normalize_dispatch_decision(decision, event=event)
        return _normalize_dispatch_decision(
            {
                "severity": "idle",
                "summary": f"Historical {event.event_type} event has no structured dispatch decision.",
                "next_action": "Run a new Worker Pool tick to generate structured dispatch decision metadata.",
                "stop_reason_hint": str(payload.get("stop_reason") or "historical_event_without_decision"),
            },
            event=event,
        )
    return _normalize_dispatch_decision(
        {
            "severity": "idle",
            "summary": "No Worker Pool dispatch decision has been recorded yet.",
            "next_action": "Materialize a worker plan and run a safe Worker Pool tick when ready.",
            "stop_reason_hint": "no_dispatch_decision",
        },
        event=None,
    )


def _normalize_dispatch_decision(decision: dict[str, Any], *, event: AgentEvent | None) -> dict[str, Any]:
    severity = str(decision.get("severity") or "idle")
    if severity not in {"ok", "idle", "review", "action_required", "blocked"}:
        severity = "review"
    return {
        "schema_version": str(decision.get("schema_version") or "netsec.agent_runtime_dispatch_decision/1"),
        "severity": severity,
        "summary": str(decision.get("summary") or "No dispatch decision summary was provided."),
        "next_action": str(decision.get("next_action") or "Review Worker Pool state before continuing."),
        "stop_reason_hint": str(decision.get("stop_reason_hint") or ""),
        "requires_user_attention": bool(decision.get("requires_user_attention", severity in {"review", "action_required", "blocked"})),
        "auto_retry_candidate_count": _int(decision.get("auto_retry_candidate_count")),
        "problem_count": _int(decision.get("problem_count")),
        "blocker_categories": _string_list(decision.get("blocker_categories")),
        "failure_categories": _string_list(decision.get("failure_categories")),
        "recommended_action_types": _string_list(decision.get("recommended_action_types")),
        "missing_required_tool_ids": _string_list(decision.get("missing_required_tool_ids")),
        "gated_tool_ids": _string_list(decision.get("gated_tool_ids")),
        "deferred_lanes": _string_list(decision.get("deferred_lanes")),
        "context_fingerprints": _string_list(decision.get("context_fingerprints")),
        "task_cues": tuple(item for item in (decision.get("task_cues") or ()) if isinstance(item, dict))[:8],
        "event_id": event.event_id if event else "",
        "event_type": event.event_type if event else "",
        "created_at": event.created_at.isoformat() if event else "",
    }


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return _dedupe([str(item).strip() for item in value if str(item).strip()])


def _dispatch_decision_status(decision: dict[str, Any]) -> ReadinessStatus:
    severity = str(decision.get("severity") or "idle")
    if severity == "blocked":
        return "blocked"
    if severity in {"review", "action_required"}:
        return "warn"
    if severity == "idle":
        return "pending"
    return "ok"


def _dispatch_decision_summary(decision: dict[str, Any]) -> str:
    severity = str(decision.get("severity") or "idle")
    problem_count = _int(decision.get("problem_count"))
    summary = str(decision.get("summary") or "")
    return f"{severity}: {summary} ({problem_count} problem cue(s))."


def _dispatch_decision_remediation(decision: dict[str, Any]) -> str:
    missing = _string_list(decision.get("missing_required_tool_ids"))
    categories = set(_string_list(decision.get("blocker_categories")))
    lanes = _string_list(decision.get("deferred_lanes"))
    if missing:
        return "Install/configure missing native Kali tools, then rerun Worker Pool service preflight or a safe Worker Pool tick."
    if "knowledge_skill" in categories or any(lane.startswith(("knowledge:", "skill:")) for lane in lanes):
        return "Update Knowledge/Skill sources, rebuild retrieval, approve matching Skills, then retry the deferred worker."
    if "evidence_gap" in categories:
        return "Open Evidence Explorer, collect target-bound proof, or downgrade the claim before retrying."
    if "operator_gate" in categories:
        return "Resolve the operator gate in the Web console; keep Host/RCE/L4/L5 on explicit Human Gate paths."
    if str(decision.get("severity") or "") == "idle":
        return "Materialize safe runtime tasks or approve Stage 1 assets before expecting Worker Pool progress."
    return str(decision.get("next_action") or "Review latest Worker Pool decision before continuing.")


def _dispatch_decision_metadata(decision: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": decision["event_id"],
        "event_type": decision["event_type"],
        "created_at": decision["created_at"],
        "severity": decision["severity"],
        "stop_reason_hint": decision["stop_reason_hint"],
        "requires_user_attention": decision["requires_user_attention"],
        "problem_count": decision["problem_count"],
        "blocker_categories": decision["blocker_categories"],
        "failure_categories": decision["failure_categories"],
        "recommended_action_types": decision["recommended_action_types"],
        "missing_required_tool_ids": decision["missing_required_tool_ids"],
        "gated_tool_ids": decision["gated_tool_ids"],
        "deferred_lanes": decision["deferred_lanes"],
        "context_fingerprints": decision["context_fingerprints"],
        "task_cues": decision["task_cues"],
    }


def _agent_tool_catalog_status(catalogs: tuple[Any, ...]) -> dict[str, Any]:
    bootstrap_tool_ids: list[str] = []
    callable_tool_ids: list[str] = []
    missing_tool_ids: list[str] = []
    missing_repairs: list[str] = []
    group_rows: list[str] = []
    roles: list[str] = []
    for catalog in catalogs:
        role = str(getattr(catalog, "agent_role", "") or "")
        phase = str(getattr(catalog, "current_phase", "") or "")
        if role:
            roles.append(f"{role}:{phase or 'unknown'}")
        for tool in tuple(getattr(catalog, "bootstrap_tools", ()) or ()):
            tool_id = str(getattr(tool, "tool_id", "") or "")
            if tool_id:
                bootstrap_tool_ids.append(tool_id)
        for tool in tuple(getattr(catalog, "callable_tools", ()) or ()):
            tool_id = str(getattr(tool, "tool_id", "") or "")
            if tool_id:
                callable_tool_ids.append(tool_id)
        for tool in tuple(getattr(catalog, "unavailable_tools", ()) or ()):
            tool_id = str(getattr(tool, "tool_id", "") or "")
            if tool_id:
                missing_tool_ids.append(tool_id)
            repair = str(getattr(tool, "repair_hint", "") or getattr(tool, "missing_reason", "") or "")
            if repair:
                missing_repairs.append(f"{tool_id}: {repair}" if tool_id else repair)
        for group in tuple(getattr(catalog, "group_summaries", ()) or ()):
            name = str(getattr(group, "tool_group", "") or "")
            if name:
                group_rows.append(
                    f"{name} {int(getattr(group, 'callable', 0) or 0)}/{int(getattr(group, 'total', 0) or 0)} callable"
                )
    bootstrap_tool_ids = _dedupe(bootstrap_tool_ids)
    callable_tool_ids = _dedupe(callable_tool_ids)
    missing_tool_ids = _dedupe(missing_tool_ids)
    group_rows = _dedupe(group_rows)
    missing_repairs = _dedupe(missing_repairs)
    return {
        "bootstrap_tool_count": len(bootstrap_tool_ids),
        "callable_tool_count": len(callable_tool_ids),
        "missing_tool_count": len(missing_tool_ids),
        "bootstrap_summary": (
            f"{len(bootstrap_tool_ids)} Tool Runtime discovery function(s) visible: {', '.join(bootstrap_tool_ids[:6]) or '-'}."
            if catalogs
            else "No Agent tool catalog was built for this readiness run."
        ),
        "callable_summary": (
            f"{len(callable_tool_ids)} phase-scoped callable tool(s) across {len(catalogs)} catalog(s): "
            f"{', '.join(callable_tool_ids[:8]) or '-'}."
        ),
        "missing_summary": (
            f"{len(missing_tool_ids)} missing registered tool(s): {', '.join(missing_tool_ids[:8])}."
            if missing_tool_ids
            else "No missing Agent-visible registered tool was detected."
        ),
        "bootstrap_metadata": {
            "roles": roles,
            "bootstrap_tools": bootstrap_tool_ids,
        },
        "callable_metadata": {
            "roles": roles,
            "callable_tools": callable_tool_ids[:32],
            "groups": group_rows[:16],
        },
        "missing_metadata": {
            "roles": roles,
            "missing_tools": missing_tool_ids[:32],
            "repair_hints": missing_repairs[:12],
        },
    }


def _category(category_id: str, title: str, checks: tuple[ReadinessCheck, ...]) -> ReadinessCategory:
    status = _rollup_status(check.status for check in checks)
    ok_count = sum(1 for check in checks if check.status == "ok")
    return ReadinessCategory(
        category_id=category_id,
        title=title,
        status=status,
        summary=f"{ok_count}/{len(checks)} check(s) are ok.",
        checks=checks,
    )


def _check(
    check_id: str,
    title: str,
    status: ReadinessStatus,
    summary: str,
    *,
    detail: str = "",
    remediation: str = "",
    metadata: dict[str, Any] | None = None,
) -> ReadinessCheck:
    return ReadinessCheck(
        check_id=check_id,
        title=title,
        status=status,
        summary=summary,
        detail=detail,
        remediation=remediation,
        metadata=metadata or {},
    )


def _rollup_status(statuses: Any) -> ReadinessStatus:
    values = tuple(statuses)
    if any(status == "blocked" for status in values):
        return "blocked"
    if any(status == "warn" for status in values):
        return "warn"
    if any(status == "pending" for status in values):
        return "pending"
    return "ok"


def _model_summary(*, model_provider: ModelProviderStatus | None, error: str | None) -> str:
    if error:
        return f"Model provider config is invalid: {error}"
    if model_provider is None:
        return "Model provider status is unavailable."
    key_state = "key ready" if model_provider.configured else "key missing"
    return (
        f"{model_provider.resolved_backend}:{model_provider.provider}/{model_provider.model}; "
        f"{key_state}; auth env {model_provider.auth_env or 'none'}."
    )


def _build_install_hints(*, passive_tools: tuple[Any, ...], web_surface_tools: tuple[Any, ...]) -> tuple[ReadinessInstallHint, ...]:
    by_tool: dict[str, Any] = {}
    for tool in (*passive_tools, *web_surface_tools):
        by_tool[getattr(tool, "binary", "")] = tool
    return tuple(
        _hint_for_tool(
            tool,
            present=bool(getattr(by_tool.get(tool), "available", False)),
            resolved_path=getattr(by_tool.get(tool), "resolved_path", None),
        )
        for tool in (
            "subfinder",
            "amass",
            "pd-httpx",
            "tlsx",
            "wafw00f",
            "cdncheck",
            "katana",
            "nuclei",
            "naabu",
            "nmap",
        )
    )


def _host_tool_hint(tool: str) -> ReadinessInstallHint:
    resolved = shutil.which(tool)
    return _hint_for_tool(tool, present=resolved is not None, resolved_path=resolved)


def _hint_for_tool(tool: str, *, present: bool, resolved_path: str | None) -> ReadinessInstallHint:
    stage, install_hint, verify_command = _TOOL_HINTS.get(
        tool,
        ("auxiliary", "Install the tool through Kali apt, upstream release, or a pinned local package.", f"{tool} --version"),
    )
    return ReadinessInstallHint(
        tool=tool,
        stage=stage,
        present=present,
        install_hint=install_hint,
        verify_command=verify_command,
        resolved_path=resolved_path,
    )


def _any_present(hints: tuple[ReadinessInstallHint, ...], names: tuple[str, ...]) -> bool:
    wanted = set(names)
    return any(hint.tool in wanted and hint.present for hint in hints)


def _tool_summary(hints: tuple[ReadinessInstallHint, ...], names: tuple[str, ...]) -> str:
    selected = [hint for hint in hints if hint.tool in set(names)]
    present = [hint.tool for hint in selected if hint.present]
    missing = [hint.tool for hint in selected if not hint.present]
    return f"present: {', '.join(present) or '-'}; missing: {', '.join(missing) or '-'}."


def _python_package_available(module_name: str) -> bool:
    return importlib.util.find_spec(module_name) is not None


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        stripped = str(value).strip()
        if stripped and stripped not in seen:
            seen.add(stripped)
            result.append(stripped)
    return result


def _knowledge_schema_status(knowledge_schema_status: dict[str, Any] | None) -> dict[str, Any]:
    if not knowledge_schema_status:
        return {
            "status": "pending",
            "summary": "SQL-backed Knowledge schema is not initialized in this run; the file-backed catalog remains active.",
            "remediation": "Configure a database_url to persist Knowledge sources, chunks and index runs in SQL.",
            "metadata": {"configured": False},
        }

    schema_version = str(knowledge_schema_status.get("schema_version") or "")
    tables = tuple(str(item) for item in knowledge_schema_status.get("tables", ()))
    latest_index_run = knowledge_schema_status.get("latest_index_run")
    latest_index = latest_index_run if isinstance(latest_index_run, dict) else {}
    index_run_count = int(knowledge_schema_status.get("index_run_count") or 0)
    configured = bool(tables)
    status = "ok" if schema_version == KNOWLEDGE_SQL_SCHEMA_VERSION and configured else "warn"
    summary = (
        (
            f"SQL-backed Knowledge schema {schema_version or 'unknown'} is available with {len(tables)} table(s); "
            f"{index_run_count} index run(s) recorded."
        )
        if configured
        else "SQL-backed Knowledge schema metadata is unavailable."
    )
    remediation = (
        "Keep the knowledge schema migrated and reindex after Knowledge imports."
        if status == "ok"
        else "Re-run Knowledge schema initialization and verify the pgvector extension helper."
    )
    return {
        "status": status,
        "summary": summary,
        "remediation": remediation,
        "metadata": {
            "configured": configured,
            "schema_version": schema_version,
            "tables": tables,
            "index_run_count": index_run_count,
            "latest_index_id": str(latest_index.get("index_id") or ""),
            "latest_embedding_provider": str(latest_index.get("embedding_provider") or ""),
            "latest_embedding_count": int(latest_index.get("embedding_count") or 0),
            "pgvector_required": bool(knowledge_schema_status.get("pgvector_required", False)),
            "embedding_table": str(knowledge_schema_status.get("embedding_table") or ""),
        },
    }


_PYTHON_VERIFY = f"{sys.executable} --version" if sys.executable else "python --version"

_TOOL_HINTS: dict[str, tuple[str, str, str]] = {
    "subfinder": ("passive_discovery", "Install ProjectDiscovery subfinder from a pinned release or go install.", "subfinder -version"),
    "amass": ("passive_discovery", "Install OWASP Amass through Kali apt or an upstream pinned release.", "amass -version"),
    "pd-httpx": ("web_surface", "Install ProjectDiscovery httpx as pd-httpx; keep the Python HTTPX CLI separate.", "pd-httpx -version"),
    "tlsx": ("web_surface", "Install ProjectDiscovery tlsx from a pinned release or go install.", "tlsx -version"),
    "wafw00f": ("boundary_detection", "Install wafw00f with Kali apt or pipx.", "wafw00f --version"),
    "cdncheck": ("boundary_detection", "Install ProjectDiscovery cdncheck from a pinned release or go install.", "cdncheck -version"),
    "katana": ("web_surface", "Install ProjectDiscovery katana for safe URL/path crawling.", "katana -version"),
    "nuclei": ("safe_validation", "Install ProjectDiscovery nuclei and keep safe templates updated.", "nuclei -version"),
    "naabu": ("web_surface", "Install ProjectDiscovery naabu for bounded port discovery.", "naabu -version"),
    "nmap": ("web_surface_host_bridge", "Install nmap through Kali apt if it is not already present.", "nmap --version"),
    "rustscan": ("host_stage_discovery", "Install rustscan through Kali apt, Cargo, or a pinned upstream release for fast approved-target port discovery.", "rustscan --version"),
    "fscan": ("host_stage_discovery", "Install fscan from a reviewed upstream release or local Kali tools directory; keep it on PATH for authorized Host-stage enumeration.", "fscan -h"),
    "masscan": ("host_stage_discovery", "Install masscan through Kali apt if you want high-speed discovery; rates remain policy bounded.", "masscan --version"),
    "whatweb": ("host_stage_fingerprinting", "Install whatweb through Kali apt for auxiliary Web fingerprinting.", "whatweb --version"),
    "msfconsole": ("host_stage_validation", "Install metasploit-framework through Kali apt for V2 Host Agent Metasploit capability.", "msfconsole --version"),
    "python": ("runtime", "Use the repository virtualenv on Kali.", _PYTHON_VERIFY),
}
