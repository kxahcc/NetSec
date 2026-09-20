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
  prepare_host_run: "task.next.prepareHostRun",
  // Terminal/administrative task states the platform used to narrate in English.
  host_mission_cancelled: "task.next.hostMissionCancelled",
  superseded_by_stage2_before_claim: "task.next.supersededBeforeClaim",
  superseded_by_stage2: "task.next.superseded",
  awaiting_worker_pool_driver: "task.next.awaitingWorkerPool",
  worker_pool_driver_blocked: "task.next.workerPoolDriverBlocked",
  // The framework bridge's own worker lanes (ledger C.150 domain D1).
  correlate_attack_paths: "task.next.correlateAttackPaths",
  load_host_skills: "task.next.loadHostSkills",
  judge_evidence_levels: "task.next.judgeEvidenceLevels",
  draft_skill_for_review: "task.next.draftSkillForReview",
  // What a Host node's execution handler asks for when it downgrades coverage (ledger C.150, D1).
  route_to_evidence_judge_downgraded: "task.next.routeToEvidenceJudgeDowngraded",
  route_to_report_recovery_with_gaps: "task.next.routeToReportRecoveryWithGaps",
  generate_host_attack_channels: "task.next.generateHostAttackChannels",
  continue_from_l1_service_recheck: "conversation.runtime.continueHostL1",
  wait_for_subagent_verdicts: "task.next.waitForSubagentVerdicts",
  wait_for_worker_result_then_resume: "task.next.waitForWorkerResultThenResume",
  inspect_recovery_then_resume_or_fork: "task.next.inspectRecoveryThenResumeOrFork",
  route_channels_to_access_validation: "task.next.routeChannelsToAccessValidation",
  run_bounded_channel_validation: "task.next.runBoundedChannelValidation",
  generate_hypotheses_from_l1_facts: "task.next.generateHypothesesFromL1Facts",
  run_bounded_service_recheck: "task.next.runBoundedServiceRecheck",
  compare_hypotheses_emit_work_orders: "task.next.compareHypothesesEmitWorkOrders",
  validate_hypotheses_before_strategy: "task.next.validateHypothesesBeforeStrategy",
  run_l2_agent_for_hypotheses: "task.next.runL2AgentForHypotheses",
  select_strategy_for_evidenced_hypotheses: "task.next.selectStrategyForEvidencedHypotheses",
  bind_exact_evidence_before_strategy: "task.next.bindExactEvidenceBeforeStrategy",
  run_bounded_validation_or_import_web_evidence: "task.next.runBoundedValidationOrImportWebEvidence",
  present_strategy_at_high_risk_gate: "task.next.presentStrategyAtHighRiskGate",
  route_strategy_to_command_primitive: "task.next.routeStrategyToCommandPrimitive",
  collect_facts_before_strategy: "task.next.collectFactsBeforeStrategy",
  require_callback_evidence_before_l4: "task.next.requireCallbackEvidenceBeforeL4",
  approve_gate_then_run_runtime: "task.next.approveGateThenRunRuntime",
  run_runtime_then_sync_evidence: "task.next.runRuntimeThenSyncEvidence",
  switch_risk_mode_before_command_primitive: "task.next.switchRiskModeBeforeCommandPrimitive",
  judge_l4_evidence_for_l5: "task.next.judgeL4EvidenceForL5",
  proceed_l5_only_if_provable: "task.next.proceedL5OnlyIfProvable",
  emit_l4_control_evidence: "task.next.emitL4ControlEvidence",
  redeclare_l4_downgrade: "task.next.redeclareL4Downgrade",
  route_finding_at_declared_level: "task.next.routeFindingAtDeclaredLevel",
  approve_l4_validation: "task.next.approveL4Validation",
  proceed_scoped_l4_validation: "task.next.proceedScopedL4Validation",
  route_impact_proof_with_scope_notes: "task.next.routeImpactProofWithScopeNotes",
  route_with_downgraded_level: "task.next.routeWithDowngradedLevel",
  emit_l5_impact_evidence: "task.next.emitL5ImpactEvidence",
  redeclare_l5_downgrade: "task.next.redeclareL5Downgrade",
  approve_l5_validation: "task.next.approveL5Validation",
  proceed_scoped_l5_validation: "task.next.proceedScopedL5Validation",
  repair_missing_proof_or_distill: "task.next.repairMissingProofOrDistill",
  sync_proof_evidence_or_keep_unproven: "task.next.syncProofEvidenceOrKeepUnproven",
  route_repair_action_or_resume: "task.next.routeRepairActionOrResume",
  create_fresh_run_or_reflect: "task.next.createFreshRunOrReflect",
  inspect_checkpoints_or_fresh_run: "task.next.inspectCheckpointsOrFreshRun",
  continue_mission_from_checkpoint: "task.next.continueMissionFromCheckpoint",
};

/** The task records' next-step codes, for the shared next-action vocabulary. */
export const TASK_NEXT_ACTION_CODE_KEYS = TASK_NEXT_ACTION_KEYS;
