from __future__ import annotations

import importlib.util
import shutil
import sys
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_knowledge_service import KNOWLEDGE_SQL_SCHEMA_VERSION
from netsec_v2_contracts import AgentEvent, Asset, HostRunRecord

from .agent_actions import collect_agent_action_candidates
from .external_policy import load_tool_policy
from .host_evidence import collect_host_run_evidence_sync_records
from .model_config import RoleModelProviderStatus, ModelProviderStatus
from .server import LOOPBACK_HOSTS, ServerSettings
from .stage2_readiness import stage2_ready_assets, stage2_web_coverage_missing_assets
from .store import EngagementRecord, WebAssessmentRecord

#: The remediation codes this module publishes.  The console owns their words
#: (`apps/web/src/features/settings/settings-action-codes.ts`), and
#: `apps/web/scripts/check-settings-actions.mjs` holds the two ends together.
READINESS_REMEDIATION_CODES: tuple[str, ...] = (
    "readiness_bind_loopback_or_auth",
    "readiness_dev_sqlite_for_alpha",
    "readiness_fix_provider_config",
    "readiness_configure_provider_before_host_runs",
    "readiness_configure_role_policies",
    "readiness_install_discovery_connector",
    "readiness_install_web_tools",
    "readiness_install_host_helpers",
    "readiness_expose_dynamic_tool_routing",
    "readiness_refresh_tool_registry",
    "readiness_use_tool_catalog_repair_hints",
    "readiness_run_discovery_then_approve",
    "readiness_probe_web_surface_or_host_review",
    "readiness_preview_handoff_before_host",
    "readiness_import_knowledge_sources",
    "readiness_install_requirements",
    "readiness_generate_and_approve_skills",
    "readiness_run_real_probes_then_review_skills",
    "readiness_open_agent_actions",
    "readiness_resolve_worker_blockers",
    "readiness_start_worker_pool_runner",
    "readiness_restart_worker_pool_runner",
    "readiness_inspect_runner_journal",
    "readiness_install_tools_then_preflight",
    "readiness_feed_deferred_workers",
    "readiness_prefer_real_probes",
    "readiness_sync_evidence_before_resume",
    "readiness_sync_evidence_or_audit",
    "readiness_configure_database_url",
    "readiness_keep_knowledge_schema_migrated",
    "readiness_rerun_knowledge_schema_init",
    "readiness_collect_proof_or_downgrade",
    "readiness_resolve_operator_gate",
    "readiness_materialize_tasks_or_approve_assets",
    "readiness_review_worker_pool_decision",
)

#: The `summary` codes for the same checks: what each check observed, in the reader's language.
#: `tests/guard/test_the_readiness_strings_are_codes.py` reads them positionally (the summary is
#: `_check`'s fourth argument) and requires every one of them to be declared here.
READINESS_SUMMARY_CODES: tuple[str, ...] = (
    "readiness_bind_with_auth",
    "readiness_bind_without_auth",
    "readiness_sql_store_configured",
    "readiness_in_memory_store",
    "readiness_role_profiles_ready",
    "readiness_role_profiles_unavailable",
    "readiness_scope_snapshot",
    "readiness_asset_counts",
    "readiness_stage2_ready_counts",
    "readiness_stage2_targets_ready",
    "readiness_stage2_requires_assets_and_model",
    "readiness_knowledge_sources",
    "readiness_reranker_available",
    "readiness_reranker_unavailable",
    "readiness_skill_counts",
    "readiness_skill_drafts",
    "readiness_agent_actions",
    "readiness_no_open_actions",
    "readiness_worker_actions_open",
    "readiness_no_worker_actions",
    "readiness_runners_reported",
    "readiness_no_runner_heartbeat",
    "readiness_runner_online_counts",
    "readiness_runner_errors",
    "readiness_no_runner_errors",
    "readiness_missing_tools",
    "readiness_no_missing_tools",
    "readiness_deferred_lanes",
    "readiness_no_deferred_lanes",
    "readiness_evidence_refs",
    "readiness_host_runs",
    "readiness_unsynced_host_runs",
    "readiness_all_host_runs_synced",
    "readiness_knowledge_schema_not_initialized",
    "readiness_knowledge_schema_unavailable",
    "readiness_no_dispatch_decision_yet",
    "readiness_historical_event_without_decision",
    "readiness_checks_summary",
    "readiness_knowledge_schema_available",
    "readiness_tool_bootstrap_summary",
    "readiness_no_tool_catalog",
    "readiness_callable_tools_summary",
    "readiness_missing_tools_summary",
    "readiness_no_missing_tools_summary",
    "readiness_dispatch_decision_ok",
    "readiness_dispatch_decision_idle",
    "readiness_dispatch_decision_review",
    "readiness_dispatch_decision_action_required",
    "readiness_model_config_invalid",
    "readiness_model_status_unavailable",
    "readiness_model_provider_status",
    "readiness_model_key_ready",
    "readiness_model_key_missing",
    "readiness_tool_presence",
)

#: The titles of the readiness categories and checks: the console words them the same
#: way, and they are positional arguments too (`_check`/`_category` argument 1).
READINESS_TITLE_CODES: tuple[str, ...] = (
    "readiness_title_control_plane_safety",
    "readiness_title_model_provider",
    "readiness_title_kali_toolchain",
    "readiness_title_agent_visible_tool_catalog",
    "readiness_title_two_stage_engagement_flow",
    "readiness_title_knowledge_and_skill_substrate",
    "readiness_title_agent_action_queue",
    "readiness_title_worker_pool_runners",
    "readiness_title_worker_pool_dispatch_decision",
    "readiness_title_evidence_recovery_and_reporting",
    "readiness_title_loopback_auth_bind_policy",
    "readiness_title_control_plane_persistence",
    "readiness_title_provider_and_key_readiness",
    "readiness_title_role_model_profiles",
    "readiness_title_passive_discovery_tools",
    "readiness_title_web_surface_tools",
    "readiness_title_host_stage_helper_tools",
    "readiness_title_tool_runtime_discovery_functions",
    "readiness_title_phase_scoped_callable_tools",
    "readiness_title_missing_agent_visible_tools",
    "readiness_title_immutable_scope_snapshot",
    "readiness_title_asset_discovery_and_approval",
    "readiness_title_web_domain_surface_coverage",
    "readiness_title_stage_2_handoff_readiness",
    "readiness_title_knowledge_catalog",
    "readiness_title_knowledge_sql_schema",
    "readiness_title_local_hybrid_retrieval_dependency",
    "readiness_title_approved_skill_registry",
    "readiness_title_skill_draft_pipeline",
    "readiness_title_open_repair_approval_and_retry_actions",
    "readiness_title_runtime_worker_blocker_actions",
    "readiness_title_external_runner_heartbeat_visibility",
    "readiness_title_online_runner_state",
    "readiness_title_runner_error_state",
    "readiness_title_latest_safe_worker_dispatch_decision",
    "readiness_title_dispatch_tool_runtime_repair_cues",
    "readiness_title_dispatch_knowledge_skill_evidence_context_lanes",
    "readiness_title_target_bound_evidence_refs",
    "readiness_title_host_run_recovery_surface",
    "readiness_title_completed_host_evidence_sync_gap",
)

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
    completed_runs = tuple(
        run
        for run in host_runs
        if run.status.value in {"succeeded", "budget_exhausted", "failed", "cancelled"}
    )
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
            "readiness_title_control_plane_safety",
            (
                _check(
                    "bind_policy",
                    "readiness_title_loopback_auth_bind_policy",
                    "ok" if safe_bind else "blocked",
                    (
                        (f"readiness_bind_with_auth:{settings.host}:{settings.port}" if settings.auth_enabled else f"readiness_bind_without_auth:{settings.host}:{settings.port}")
                    ),
                    remediation="readiness_bind_loopback_or_auth",
                    metadata={
                        "host": settings.host,
                        "port": settings.port,
                        "auth_enabled": settings.auth_enabled,
                    },
                ),
                _check(
                    "database_persistence",
                    "readiness_title_control_plane_persistence",
                    "ok" if settings.database_url else "warn",
                    (
                        "readiness_sql_store_configured"
                        if settings.database_url
                        else "readiness_in_memory_store"
                    ),
                    remediation=(
                        "readiness_dev_sqlite_for_alpha"
                    ),
                    metadata={"database_configured": bool(settings.database_url)},
                ),
            ),
        ),
        _category(
            "model_provider",
            "readiness_title_model_provider",
            (
                _check(
                    "model_config",
                    "readiness_title_provider_and_key_readiness",
                    "blocked" if model_provider_error else ("ok" if model_configured else "warn"),
                    _model_summary(model_provider=model_provider, error=model_provider_error),
                    remediation=(
                        "readiness_fix_provider_config"
                        if model_provider_error
                        else "readiness_configure_provider_before_host_runs"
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
                    "readiness_title_role_model_profiles",
                    "ok" if role_profiles and role_ready_count == role_count else ("warn" if role_profiles else "pending"),
                    (
                        f"readiness_role_profiles_ready:{role_ready_count}/{role_count}"
                        if role_profiles
                        else "readiness_role_profiles_unavailable"
                    ),
                    remediation="readiness_configure_role_policies",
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
            "readiness_title_kali_toolchain",
            (
                _check(
                    "passive_tools",
                    "readiness_title_passive_discovery_tools",
                    "ok" if _any_present(tool_hints, ("subfinder", "amass")) else "warn",
                    _tool_summary(tool_hints, ("subfinder", "amass")),
                    remediation="readiness_install_discovery_connector",
                ),
                _check(
                    "web_surface_tools",
                    "readiness_title_web_surface_tools",
                    "ok" if not missing_core_tools else "warn",
                    _tool_summary(tool_hints, ("pd-httpx", "tlsx", "wafw00f", "cdncheck", "katana", "nuclei", "naabu", "nmap")),
                    remediation="readiness_install_web_tools",
                    metadata={"missing_core_tools": list(missing_core_tools)},
                ),
                _check(
                    "host_tools",
                    "readiness_title_host_stage_helper_tools",
                    "ok" if _any_present(host_tool_hints, ("msfconsole", "whatweb", "rustscan", "fscan")) else "warn",
                    _tool_summary(host_tool_hints, ("rustscan", "fscan", "masscan", "whatweb", "msfconsole")),
                    remediation="readiness_install_host_helpers",
                ),
            ),
        ),
        _category(
            "agent_tool_catalog",
            "readiness_title_agent_visible_tool_catalog",
            (
                _check(
                    "tool_runtime_discovery",
                    "readiness_title_tool_runtime_discovery_functions",
                    "ok" if agent_tool_catalog_check["bootstrap_tool_count"] else "warn",
                    agent_tool_catalog_check["bootstrap_summary"],
                    remediation="readiness_expose_dynamic_tool_routing",
                    metadata=agent_tool_catalog_check["bootstrap_metadata"],
                ),
                _check(
                    "phase_tool_envelope",
                    "readiness_title_phase_scoped_callable_tools",
                    "ok" if agent_tool_catalog_check["callable_tool_count"] else "warn",
                    agent_tool_catalog_check["callable_summary"],
                    remediation="readiness_refresh_tool_registry",
                    metadata=agent_tool_catalog_check["callable_metadata"],
                ),
                _check(
                    "missing_agent_tools",
                    "readiness_title_missing_agent_visible_tools",
                    "warn" if agent_tool_catalog_check["missing_tool_count"] else "ok",
                    agent_tool_catalog_check["missing_summary"],
                    remediation="readiness_use_tool_catalog_repair_hints",
                    metadata=agent_tool_catalog_check["missing_metadata"],
                ),
            ),
        ),
        _category(
            "engagement_flow",
            "readiness_title_two_stage_engagement_flow",
            (
                _check(
                    "scope_snapshot",
                    "readiness_title_immutable_scope_snapshot",
                    "ok",
                    f"readiness_scope_snapshot:{engagement.scope_snapshot.snapshot_id}|{len(engagement.scope_snapshot.allowed_roots)}",
                    metadata={"risk_mode": engagement.scope_snapshot.risk_mode.value},
                ),
                _check(
                    "asset_inventory",
                    "readiness_title_asset_discovery_and_approval",
                    "ok" if approved_assets else ("pending" if assets else "pending"),
                    f"readiness_asset_counts:{len(assets)}|{len(candidate_assets)}|{len(approved_assets)}",
                    remediation="readiness_run_discovery_then_approve",
                ),
                _check(
                    "web_surface_coverage",
                    "readiness_title_web_domain_surface_coverage",
                    "ok" if approved_assessed else ("pending" if approved_assets else "pending"),
                    (
                        f"readiness_stage2_ready_counts:{len(approved_assessed)}|{len(approved_unassessed)}"
                    ),
                    remediation="readiness_probe_web_surface_or_host_review",
                    metadata={
                        "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
                        "web_url_count": len(assessment.web_surface.urls) if assessment else 0,
                    },
                ),
                _check(
                    "stage2_handoff",
                    "readiness_title_stage_2_handoff_readiness",
                    "ok" if approved_assessed and model_configured else "pending",
                    (
                        "readiness_stage2_targets_ready"
                        if approved_assessed and model_configured
                        else "readiness_stage2_requires_assets_and_model"
                    ),
                    remediation="readiness_preview_handoff_before_host",
                ),
            ),
        ),
        _category(
            "knowledge_skills",
            "readiness_title_knowledge_and_skill_substrate",
            (
                _check(
                    "knowledge_sources",
                    "readiness_title_knowledge_catalog",
                    "ok" if knowledge_source_count else "warn",
                    f"readiness_knowledge_sources:{knowledge_source_count}",
                    remediation="readiness_import_knowledge_sources",
                    metadata={"knowledge_source_count": knowledge_source_count},
                ),
                _check(
                    "knowledge_sql_schema",
                    "readiness_title_knowledge_sql_schema",
                    knowledge_schema_check["status"],
                    knowledge_schema_check["summary"],
                    remediation=knowledge_schema_check["remediation"],
                    metadata=knowledge_schema_check["metadata"],
                ),
                _check(
                    "hybrid_retrieval_dependency",
                    "readiness_title_local_hybrid_retrieval_dependency",
                    "ok" if hybrid_retrieval_ready else "warn",
                    (
                        "readiness_reranker_available"
                        if hybrid_retrieval_ready
                        else "readiness_reranker_unavailable"
                    ),
                    remediation="readiness_install_requirements",
                    metadata={"package": "sklearn", "available": hybrid_retrieval_ready},
                ),
                _check(
                    "approved_skills",
                    "readiness_title_approved_skill_registry",
                    "ok" if approved_skill_count else "pending",
                    f"readiness_skill_counts:{approved_skill_count}|{skill_draft_count}",
                    remediation="readiness_generate_and_approve_skills",
                    metadata={
                        "approved_skill_count": approved_skill_count,
                        "skill_draft_count": skill_draft_count,
                    },
                ),
                _check(
                    "skill_drafts",
                    "readiness_title_skill_draft_pipeline",
                    "ok" if skill_draft_count else "pending",
                    f"readiness_skill_drafts:{skill_draft_count}",
                    remediation="readiness_run_real_probes_then_review_skills",
                ),
            ),
        ),
        _category(
            "agent_actions",
            "readiness_title_agent_action_queue",
            (
                _check(
                    "open_agent_actions",
                    "readiness_title_open_repair_approval_and_retry_actions",
                    "warn" if open_agent_actions else "ok",
                    (
                        f"readiness_agent_actions:{len(open_agent_actions)}|{len(awaiting_user_actions)}|{len(ready_retry_actions)}"
                        if open_agent_actions
                        else "readiness_no_open_actions"
                    ),
                    remediation="readiness_open_agent_actions",
                    metadata={
                        "open_action_ids": [action.action_id for action in open_agent_actions[:8]],
                        "awaiting_user_count": len(awaiting_user_actions),
                        "ready_for_retry_count": len(ready_retry_actions),
                    },
                ),
                _check(
                    "runtime_worker_action_queue",
                    "readiness_title_runtime_worker_blocker_actions",
                    "warn" if open_runtime_worker_actions else "ok",
                    (
                        f"readiness_worker_actions_open:{len(open_runtime_worker_actions)}"
                        if open_runtime_worker_actions
                        else "readiness_no_worker_actions"
                    ),
                    remediation="readiness_resolve_worker_blockers",
                    metadata={
                        "runtime_worker_action_count": len(runtime_worker_actions),
                        "open_runtime_worker_action_ids": [action.action_id for action in open_runtime_worker_actions[:8]],
                    },
                ),
            ),
        ),
        _category(
            "worker_pool_runners",
            "readiness_title_worker_pool_runners",
            (
                _check(
                    "runner_heartbeat_visibility",
                    "readiness_title_external_runner_heartbeat_visibility",
                    "ok" if worker_pool_runners["runner_count"] else "pending",
                    (
                        f"readiness_runners_reported:{worker_pool_runners['runner_count']}"
                        if worker_pool_runners["runner_count"]
                        else "readiness_no_runner_heartbeat"
                    ),
                    remediation=(
                        "readiness_start_worker_pool_runner"
                    ),
                    metadata=worker_pool_runners,
                ),
                _check(
                    "runner_online_state",
                    "readiness_title_online_runner_state",
                    "ok"
                    if worker_pool_runners["online_runner_count"]
                    else ("warn" if worker_pool_runners["runner_count"] else "pending"),
                    (
                        f"readiness_runner_online_counts:{worker_pool_runners['online_runner_count']}|{worker_pool_runners['stale_runner_count']}"
                    ),
                    remediation="readiness_restart_worker_pool_runner",
                    metadata={
                        "online_runner_ids": worker_pool_runners["online_runner_ids"],
                        "stale_runner_ids": worker_pool_runners["stale_runner_ids"],
                    },
                ),
                _check(
                    "runner_error_state",
                    "readiness_title_runner_error_state",
                    "warn" if worker_pool_runners["error_runner_count"] else "ok",
                    (
                        f"readiness_runner_errors:{worker_pool_runners['error_runner_count']}"
                        if worker_pool_runners["error_runner_count"]
                        else "readiness_no_runner_errors"
                    ),
                    remediation="readiness_inspect_runner_journal",
                    metadata={"error_runner_ids": worker_pool_runners["error_runner_ids"]},
                ),
            ),
        ),
        _category(
            "worker_pool_decision",
            "readiness_title_worker_pool_dispatch_decision",
            (
                _check(
                    "latest_dispatch_decision",
                    "readiness_title_latest_safe_worker_dispatch_decision",
                    _dispatch_decision_status(latest_dispatch_decision),
                    _dispatch_decision_summary(latest_dispatch_decision),
                    remediation=_dispatch_decision_remediation(latest_dispatch_decision),
                    metadata=_dispatch_decision_metadata(latest_dispatch_decision),
                ),
                _check(
                    "dispatch_missing_tools",
                    "readiness_title_dispatch_tool_runtime_repair_cues",
                    "warn" if latest_dispatch_decision["missing_required_tool_ids"] else "ok",
                    (
                        f"readiness_missing_tools:{len(latest_dispatch_decision['missing_required_tool_ids'])}|{', '.join(latest_dispatch_decision['missing_required_tool_ids'][:8])}"
                        if latest_dispatch_decision["missing_required_tool_ids"]
                        else "readiness_no_missing_tools"
                    ),
                    remediation="readiness_install_tools_then_preflight",
                    metadata={
                        "missing_required_tool_ids": latest_dispatch_decision["missing_required_tool_ids"],
                        "gated_tool_ids": latest_dispatch_decision["gated_tool_ids"],
                    },
                ),
                _check(
                    "dispatch_context_lanes",
                    "readiness_title_dispatch_knowledge_skill_evidence_context_lanes",
                    "warn" if latest_dispatch_decision["deferred_lanes"] else "ok",
                    (
                        f"readiness_deferred_lanes:{len(latest_dispatch_decision['deferred_lanes'])}|{', '.join(latest_dispatch_decision['deferred_lanes'][:8])}"
                        if latest_dispatch_decision["deferred_lanes"]
                        else "readiness_no_deferred_lanes"
                    ),
                    remediation="readiness_feed_deferred_workers",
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
            "readiness_title_evidence_recovery_and_reporting",
            (
                _check(
                    "evidence_refs",
                    "readiness_title_target_bound_evidence_refs",
                    "ok" if evidence_ref_count + host_evidence_ref_count else "pending",
                    f"readiness_evidence_refs:{evidence_ref_count}|{host_evidence_ref_count}",
                    remediation="readiness_prefer_real_probes",
                ),
                _check(
                    "host_recovery",
                    "readiness_title_host_run_recovery_surface",
                    "ok" if syncs else ("pending" if host_runs else "pending"),
                    (
                        f"readiness_host_runs:{len(host_runs)}|{len(prepared_runs)}|{len(running_runs)}|{len(syncs)}"
                    ),
                    remediation="readiness_sync_evidence_before_resume",
                    metadata={"completed_unsynced_run_count": len(completed_unsynced_runs)},
                ),
                _check(
                    "completed_sync_gap",
                    "readiness_title_completed_host_evidence_sync_gap",
                    "warn" if completed_unsynced_runs else "ok",
                    (
                        f"readiness_unsynced_host_runs:{len(completed_unsynced_runs)}"
                        if completed_unsynced_runs
                        else "readiness_all_host_runs_synced"
                    ),
                    remediation="readiness_sync_evidence_or_audit",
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
                "summary": f"readiness_historical_event_without_decision:{event.event_type}",
                "next_action": "run_new_dispatch",
                "stop_reason_hint": str(payload.get("stop_reason") or "historical_event_without_decision"),
            },
            event=event,
        )
    return _normalize_dispatch_decision(
        {
            "severity": "idle",
            "summary": "readiness_no_dispatch_decision_yet",
            "next_action": "materialize_plan_and_tick",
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
    # The severity is a code of its own, and the nested summary is one too: the console phrases
    # the outer code and resolves the inner one before it says the line.
    severity_code = {
        "ok": "readiness_dispatch_decision_ok",
        "idle": "readiness_dispatch_decision_idle",
        "review": "readiness_dispatch_decision_review",
        "action_required": "readiness_dispatch_decision_action_required",
    }.get(severity, "readiness_dispatch_decision_idle")
    return f"{severity_code}:{problem_count}|{summary}"


def _dispatch_decision_remediation(decision: dict[str, Any]) -> str:
    missing = _string_list(decision.get("missing_required_tool_ids"))
    categories = set(_string_list(decision.get("blocker_categories")))
    lanes = _string_list(decision.get("deferred_lanes"))
    if missing:
        return "readiness_install_tools_then_preflight"
    if "knowledge_skill" in categories or any(lane.startswith(("knowledge:", "skill:")) for lane in lanes):
        return "readiness_feed_deferred_workers"
    if "evidence_gap" in categories:
        return "readiness_collect_proof_or_downgrade"
    if "operator_gate" in categories:
        return "readiness_resolve_operator_gate"
    if str(decision.get("severity") or "") == "idle":
        return "readiness_materialize_tasks_or_approve_assets"
    return str(decision.get("next_action") or "readiness_review_worker_pool_decision")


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
            f"readiness_tool_bootstrap_summary:{len(bootstrap_tool_ids)}|{', '.join(bootstrap_tool_ids[:6]) or '-'}"
            if catalogs
            else "readiness_no_tool_catalog"
        ),
        "callable_summary": (
            f"readiness_callable_tools_summary:{len(callable_tool_ids)}|{len(catalogs)}|{', '.join(callable_tool_ids[:8]) or '-'}"
        ),
        "missing_summary": (
            f"readiness_missing_tools_summary:{len(missing_tool_ids)}|{', '.join(missing_tool_ids[:8])}"
            if missing_tool_ids
            else "readiness_no_missing_tools_summary"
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
        summary=f"readiness_checks_summary:{ok_count}/{len(checks)}",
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
        return f"readiness_model_config_invalid:{error}"
    if model_provider is None:
        return "readiness_model_status_unavailable"
    key_state = "readiness_model_key_ready" if model_provider.configured else "readiness_model_key_missing"
    return (
        f"readiness_model_provider_status:{model_provider.resolved_backend}:"
        f"{model_provider.provider}/{model_provider.model}|{key_state}"
        f"|{model_provider.auth_env or 'none'}"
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
    return f"readiness_tool_presence:{', '.join(present) or '-'}|{', '.join(missing) or '-'}"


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
            "summary": "readiness_knowledge_schema_not_initialized",
            "remediation": "readiness_configure_database_url",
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
            f"readiness_knowledge_schema_available:{schema_version or 'unknown'}|{len(tables)}|{index_run_count}"
        )
        if configured
        else "readiness_knowledge_schema_unavailable"
    )
    remediation = (
        "readiness_keep_knowledge_schema_migrated"
        if status == "ok"
        else "readiness_rerun_knowledge_schema_init"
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

_TOOL_HINTS = {key: tuple(values) for key, values in load_tool_policy()["tool_hints"].items()}
