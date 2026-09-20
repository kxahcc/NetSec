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
};

/** The task records' next-step codes, for the shared next-action vocabulary. */
export const TASK_NEXT_ACTION_CODE_KEYS = TASK_NEXT_ACTION_KEYS;
