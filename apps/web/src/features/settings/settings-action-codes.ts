/**
 * The control plane's next-step codes, and the copy each one reads as.
 *
 * The system-status card used to receive finished English sentences
 * (`Configure a model provider and API key from Settings before real LLM execution.`) and
 * translate them by matching the sentence in this file -- so the reader's language depended
 * on a regex, and the one sentence with no rule reached a Chinese screen verbatim (the
 * all-checks-passed line).  `flow_state.recommended_actions` moved to the same shape
 * earlier, with `tests/unit/test_flow_state_codes.py` guarding it.
 *
 * One code, one key: `apps/web/scripts/check-settings-actions.mjs` reads the producer's own
 * code list (`SYSTEM_STATUS_ACTION_CODES` in `app_helpers.py`), this table, and both
 * locales, and fails when a code has no phrase, when a phrase is missing from a locale, or
 * when this table names a code the producer no longer emits.
 */
export const SETTINGS_ACTION_LABELS: Record<string, string> = {
  configure_model_provider: "settings.action.configureModel",
  use_postgres_pgvector: "settings.action.postgres",
  enable_embedding_provider: "settings.action.embedding",
  install_missing_kali_tools: "settings.action.installKaliTools",
  create_task_then_validate: "settings.action.createTaskThenValidate",
  readiness_bind_loopback_or_auth: "settings.remediation.BindLoopbackOrAuth",
  readiness_dev_sqlite_for_alpha: "settings.remediation.DevSqliteForAlpha",
  readiness_fix_provider_config: "settings.remediation.FixProviderConfig",
  readiness_configure_provider_before_host_runs: "settings.remediation.ConfigureProviderBeforeHostRuns",
  readiness_configure_role_policies: "settings.remediation.ConfigureRolePolicies",
  readiness_install_discovery_connector: "settings.remediation.InstallDiscoveryConnector",
  readiness_install_web_tools: "settings.remediation.InstallWebTools",
  readiness_install_host_helpers: "settings.remediation.InstallHostHelpers",
  readiness_expose_dynamic_tool_routing: "settings.remediation.ExposeDynamicToolRouting",
  readiness_refresh_tool_registry: "settings.remediation.RefreshToolRegistry",
  readiness_use_tool_catalog_repair_hints: "settings.remediation.UseToolCatalogRepairHints",
  readiness_run_discovery_then_approve: "settings.remediation.RunDiscoveryThenApprove",
  readiness_probe_web_surface_or_host_review: "settings.remediation.ProbeWebSurfaceOrHostReview",
  readiness_preview_handoff_before_host: "settings.remediation.PreviewHandoffBeforeHost",
  readiness_import_knowledge_sources: "settings.remediation.ImportKnowledgeSources",
  readiness_install_requirements: "settings.remediation.InstallRequirements",
  readiness_generate_and_approve_skills: "settings.remediation.GenerateAndApproveSkills",
  readiness_run_real_probes_then_review_skills: "settings.remediation.RunRealProbesThenReviewSkills",
  readiness_open_agent_actions: "settings.remediation.OpenAgentActions",
  readiness_resolve_worker_blockers: "settings.remediation.ResolveWorkerBlockers",
  readiness_start_worker_pool_runner: "settings.remediation.StartWorkerPoolRunner",
  readiness_restart_worker_pool_runner: "settings.remediation.RestartWorkerPoolRunner",
  readiness_inspect_runner_journal: "settings.remediation.InspectRunnerJournal",
  readiness_install_tools_then_preflight: "settings.remediation.InstallToolsThenPreflight",
  readiness_feed_deferred_workers: "settings.remediation.FeedDeferredWorkers",
  readiness_prefer_real_probes: "settings.remediation.PreferRealProbes",
  readiness_sync_evidence_before_resume: "settings.remediation.SyncEvidenceBeforeResume",
  readiness_sync_evidence_or_audit: "settings.remediation.SyncEvidenceOrAudit",
  readiness_configure_database_url: "settings.remediation.ConfigureDatabaseUrl",
  readiness_keep_knowledge_schema_migrated: "settings.remediation.KeepKnowledgeSchemaMigrated",
  readiness_rerun_knowledge_schema_init: "settings.remediation.RerunKnowledgeSchemaInit",
  readiness_install_tools_then_preflight: "settings.remediation.InstallToolsThenPreflight",
  readiness_feed_deferred_workers: "settings.remediation.FeedDeferredWorkers",
  readiness_collect_proof_or_downgrade: "settings.remediation.CollectProofOrDowngrade",
  readiness_resolve_operator_gate: "settings.remediation.ResolveOperatorGate",
  readiness_materialize_tasks_or_approve_assets:
    "settings.remediation.MaterializeTasksOrApproveAssets",
  readiness_review_worker_pool_decision: "settings.remediation.ReviewWorkerPoolDecision",
};
