/**
 * The project flow's own words.
 *
 * `flow_state.blockers` and `flow_state.recommended_actions` carry codes now: the backend says
 * *what* is true (`web_surface_assessment_pending`), the console says it in the reader's
 * language, and the numbers come from the metrics the same projection already publishes.  An
 * English sentence produced by the platform used to travel straight onto a Chinese screen
 * (ledger C.53c), and "下一步" read as an instruction written for the machine.
 *
 * An unknown code is shown as the code itself, in a monospace span: that is diagnosable, and it
 * is honest about the console not having words for it yet.
 */

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const BLOCKER_KEYS: Record<string, string> = {
  web_surface_assessment_pending: "flow.blocker.webSurfacePending",
  host_runtime_failed: "flow.blocker.hostRuntimeFailed",
  host_runtime_cancelled: "flow.blocker.hostRuntimeCancelled",
};

const RECOMMENDATION_KEYS: Record<string, string> = {
  run_passive_discovery_or_ingest_candidates: "flow.next.runPassiveDiscovery",
  wait_for_passive_discovery: "flow.next.waitForPassiveDiscovery",
  review_candidate_assets: "flow.next.reviewCandidateAssets",
  confirm_root_scope: "flow.next.confirmRootScope",
  probe_unmeasured_assets: "flow.next.probeUnmeasuredAssets",
  review_web_candidates_and_choose_skills: "flow.next.reviewWebCandidates",
  preview_handoff_and_prepare_host_runs: "flow.next.previewHandoff",
  prepare_direct_host_run: "flow.next.prepareDirectHostRun",
  keep_prepared_host_missions: "flow.next.keepPreparedHostMissions",
  monitor_host_runs: "flow.next.monitorHostRuns",
  inspect_failed_host_run: "flow.next.inspectFailedHostRun",
  configure_model_provider: "flow.next.configureModelProvider",
  // The flow's own `next_action` used to be an English sentence keyed by the node it stopped
  // at; it publishes the node's code now (ledger C.150), and these are the four codes that
  // only that field needs.
  review_stage1_coverage: "flow.next.reviewStage1Coverage",
  review_evidence_and_next_steps: "flow.next.reviewEvidence",
  review_report_and_conformance: "flow.next.reviewReport",
  // The deterministic graph walk's own transitions (`graph_semantics.build_node_patch`), same
  // vocabulary, same reader.
  route_from_confirmed_scope: "flow.next.routeFromScope",
  normalize_discovered_assets: "flow.next.normalizeDiscovery",
  advance_asm_depth_lanes: "flow.next.advanceAsmDepth",
  run_host_pentest_stage: "flow.next.runHostPentest",
  draft_skill_from_evidence: "flow.next.draftSkill",
};

/** The recommendation codes, for the shared next-action vocabulary (`nextActionLabel`). */
export const FLOW_RECOMMENDATION_KEYS = RECOMMENDATION_KEYS;

export type FlowMetrics = Record<string, string | number | boolean> | undefined;

export function flowBlockerLabel(code: string, L: Localizer, metrics?: FlowMetrics): string {
  const key = String(code || "").trim();
  if (!key) return "";
  if (key === "web_surface_assessment_pending") {
    const pending = Number(metrics?.approved_unassessed_asset_count ?? 0);
    return L("flow.blocker.webSurfacePending", { count: pending });
  }
  const mapped = BLOCKER_KEYS[key];
  if (mapped) return L(mapped);
  // A code with a detail ("snapshot_check_failed:reason") keeps the detail after the phrase.
  const [head, ...detail] = key.split(":");
  const detailKey = BLOCKER_KEYS[head];
  if (detailKey) {
    return detail.length ? `${L(detailKey)}（${detail.join(":").trim()}）` : L(detailKey);
  }
  return key;
}

export function flowRecommendationLabel(code: string, L: Localizer): string {
  const key = String(code || "").trim();
  if (!key) return "";
  const mapped = RECOMMENDATION_KEYS[key];
  return mapped ? L(mapped) : key;
}

export function flowRecommendationsLabel(codes: readonly string[] | undefined, L: Localizer): string {
  return (codes || []).map((code) => flowRecommendationLabel(code, L)).filter(Boolean).join("；");
}
