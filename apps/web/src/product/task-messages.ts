/**
 * The task records' own next-step words.
 *
 * A task's `next_action` used to be an English sentence written by the platform ("Schedule this
 * task when dependencies, scope, and resource budget are ready.") and rendered verbatim in a
 * Chinese console -- the field mixed platform guidance with the model's own plan, so the console
 * could not tell them apart (ledger C.150, domain D1).  Platform guidance is a code now; the
 * model's own sentence stays a sentence, because that is the record of what the model decided.
 *
 * Codes shared with the project flow (`product/flow-messages.ts`) are not repeated here: the
 * console merges both tables into the one next-action vocabulary it renders.
 */
import { LEGACY_TASK_NEXT_ACTION_CODE_KEYS } from "./task-messages-legacy";

const TASK_NEXT_ACTION_KEYS: Record<string, string> = {
  await_dependencies_and_budget: "task.next.awaitDependencies",
  route_engagement_through_stages: "task.next.routeThroughStages",
  review_ownership_before_active_probes: "task.next.reviewOwnershipFirst",
  keep_web_findings_as_candidates: "task.next.keepWebFindings",
  retrieve_cited_knowledge: "task.next.retrieveCitedKnowledge",
  recommend_skills_and_distill: "task.next.recommendSkills",
  keep_claim_levels_distinct: "task.next.keepClaimLevels",
  continue_current_phase: "task.next.continuePhase",
  probe_web_surface_safely: "task.next.probeWebSurfaceSafely",
  use_safe_templates_and_hand_off: "task.next.safeTemplates",
  continue_evidence_driven_proof_loop: "task.next.continueProofLoop",
  route_next_phase_ask_at_gates: "task.next.routeNextPhase",
  // Host-run-backed tasks carry the run id after a colon; the console names the run.
  keep_scheduled_host_mission: "task.next.keepHostMissionScheduled",
  monitor_host_run: "task.next.monitorHostRun",
  sync_host_run_evidence: "task.next.syncHostRunEvidence",
  inspect_host_run_recovery: "task.next.inspectHostRunRecovery",
  defer_raw_context_to_resource_read: "task.next.deferRawContextToResourceRead",
  review_host_handoff_before_start: "task.next.reviewHostHandoffBeforeStart",
  create_retry_branch_for_expired_work: "task.next.createRetryBranchForExpiredWork",
  prepare_host_run: "task.next.prepareHostRun",
  // Terminal/administrative task states the platform used to narrate in English.
  host_mission_cancelled: "task.next.hostMissionCancelled",
  task_cancelled: "task.next.taskCancelled",
  superseded_by_stage2_before_claim: "task.next.supersededBeforeClaim",
  superseded_by_stage2: "task.next.superseded",
  report_writer_superseded: "task.next.reportWriterSuperseded",
  // The runtime board closes rows the run never reached; this is the code the
  // sweep writes, and it had no phrase, so the console printed the raw token.
  // The framework bridge's own worker lanes (ledger C.150 domain D1).
  correlate_attack_paths: "task.next.correlateAttackPaths",
  load_host_skills: "task.next.loadHostSkills",
  judge_evidence_levels: "task.next.judgeEvidenceLevels",
  draft_skill_for_review: "task.next.draftSkillForReview",
  // What a Host node's execution handler asks for when it downgrades coverage (ledger C.150, D1).
  platform_auto_retry: "task.next.platformAutoRetry",
  eval_report_not_accepted: "task.next.evalReportNotAccepted",
  host_run_terminal_task_closed: "task.next.hostRunTerminalTaskClosed",
  no_work_look_for_more_surface: "task.next.noWorkLookForMoreSurface",
  work_selected_obligation: "task.next.workSelectedObligation",
  adjust_maintenance_filters: "task.next.adjustMaintenanceFilters",
  inspect_leases_and_heartbeat: "task.next.inspectLeasesAndHeartbeat",
  tick_worker_or_inspect_reports: "task.next.tickWorkerOrInspectReports",
  run_new_dispatch: "task.next.runNewDispatch",
  tick_pool_after_materialize: "task.next.tickPoolAfterMaterialize",
  claim_task_and_return_facts: "task.next.claimTaskAndReturnFacts",
  use_memory_to_avoid_repeats: "task.next.useMemoryToAvoidRepeats",
  use_cited_hits_for_reasoning: "task.next.useCitedHitsForReasoning",
  retry_retrieval_after_new_facts: "task.next.retryRetrievalAfterNewFacts",
  fetch_network_context_when_needed: "task.next.fetchNetworkContextWhenNeeded",
  search_skills_before_risky_sequences: "task.next.searchSkillsBeforeRiskySequences",
  continue_command_primitive_with_proof: "task.next.continueCommandPrimitiveWithProof",
  decide_proposed_host_action: "task.next.decideProposedHostAction",
  decide_or_reenable_auto_approval: "task.next.decideOrReenableAutoApproval",
  materialize_plan_and_tick: "task.next.materializePlanAndTick",
  // A code whose detail is a contract field name: the phrase deliberately has no {value1}, so
  // the field name never reaches the screen (ledger C.150, domain D1).
  paused_tasks_waiting_for_driver: "task.next.pausedTasksWaitingForDriver",
  // A task branched off another one (fork / retry / resume), by branch mode.
  forked_from_source_task: "task.next.forkedFromSourceTask",
  retried_from_source_task: "task.next.retriedFromSourceTask",
  resumed_from_source_task: "task.next.resumedFromSourceTask",
  continue_host_target_loop: "task.next.continueHostTargetLoop",
  collect_target_bound_evidence: "task.next.collectTargetBoundEvidence",
  import_knowledge_or_enable_online_search: "task.next.importKnowledgeOrEnableOnlineSearch",
  repair_then_retry_task: "task.next.repairThenRetryTask",
  superseded_by_newer_asm_generation: "task.next.supersededByNewerAsmGeneration",
  review_pending_action: "task.next.reviewPendingAction",
  // The cockpit's own two steps when nothing else names one.
  continue_or_fork_paused_session: "task.next.continueOrForkPausedSession",
  review_profile_updates_then_retry: "task.next.reviewProfileUpdatesThenRetry",
  // What a dispatch decision or a worker's own default asks for next.
  resolve_operator_gate: "task.next.resolveOperatorGate",
  review_deferred_lanes_and_retry: "task.next.reviewDeferredLanesAndRetry",
  use_agent_worker_or_diagnostics: "task.next.useAgentWorkerOrDiagnostics",
  direct_report_writer_running: "task.next.directReportWriterRunning",
  enable_worker_pool: "task.next.enableWorkerPool",
  resume_pool_after_blockers: "task.next.resumePoolAfterBlockers",
  tick_pool_to_reap_leases: "task.next.tickPoolToReapLeases",
  restart_background_runner: "task.next.restartBackgroundRunner",
  pool_idle_run_closed: "task.next.poolIdleRunClosed",
  pool_idle_nothing_to_claim: "task.next.poolIdleNothingToClaim",
  tick_pool_or_wait_for_runner: "task.next.tickPoolOrWaitForRunner",
  wait_for_leases_before_concurrency: "task.next.waitForLeasesBeforeConcurrency",
  switch_risk_mode_before_command_primitive: "task.next.switchRiskModeBeforeCommandPrimitive",
  // The persistent Host target session.  One logical target owns one task while it moves
  // through evidence collection, gates, subagents and close-out.
  // Codes on the evidence path that previously reached the console as raw tokens.
  report_writer_completed: "task.next.reportWriterCompleted",
  report_writer_completed_superseded_by_newer_success: "task.next.reportWriterCompletedSuperseded",
  retry_report_writer_after_process_interruption: "task.next.retryReportWriterAfterProcessInterruption",
  retry_report_writer_after_worker_capacity_recovers: "task.next.retryReportWriterAfterCapacityRecovers",
  retry_report_writer_after_reading_the_error: "task.next.retryReportWriterAfterReadingTheError",
  retry_report_writer_after_restart: "task.next.retryReportWriterAfterRestart",
};

/** The task records' next-step codes, for the shared next-action vocabulary. */
export const TASK_NEXT_ACTION_CODE_KEYS = {
  ...LEGACY_TASK_NEXT_ACTION_CODE_KEYS,
  ...TASK_NEXT_ACTION_KEYS,
};
