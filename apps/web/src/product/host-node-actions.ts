/**
 * What each Host graph node is for, in the reader's language.
 *
 * A Host node task's `next_action` used to be an English sentence the control plane picked from
 * its own node -> sentence table, while this console kept a *second* node -> words table for the
 * same fact -- and the console's copy was never wired to anything (ledger C.150, domain D1).
 * The platform publishes the node id now, which is the code for "this node's step", and this is
 * the one place that turns it into words.  The two non-node states keep codes of their own.
 *
 * The words live in the locale catalogues as `host.nextAction.*`; `HOST_NODE_IDS` is what
 * `tests/guard/test_the_host_node_actions_are_named.py` checks against the graph's own node list.
 */

const HOST_NODE_ACTION_KEYS: Record<string, string> = {
  host_context_bootstrap: "host.nextAction.host_context_bootstrap",
  l1_service_recheck: "host.nextAction.l1_service_recheck",
  l2_hypothesis_generation: "host.nextAction.l2_hypothesis_generation",
  l3_safe_validation: "host.nextAction.l3_safe_validation",
  poc_strategy_selection: "host.nextAction.poc_strategy_selection",
  host_high_risk_gate: "host.nextAction.host_high_risk_gate",
  command_primitive_verification: "host.nextAction.command_primitive_verification",
  l4_control_validation: "host.nextAction.l4_control_validation",
  l5_impact_validation: "host.nextAction.l5_impact_validation",
  host_evidence_judge: "host.nextAction.host_evidence_judge",
  host_repair_reflection: "host.nextAction.host_repair_reflection",
  host_checkpoint_resume: "host.nextAction.host_checkpoint_resume",
  host_report_recovery: "host.nextAction.host_report_recovery",
  web_attack_channel_review: "host.nextAction.web_attack_channel_review",
  web_existence_validation: "host.nextAction.web_existence_validation",
  web_access_validation: "host.nextAction.web_access_validation",
};

const HOST_STATE_ACTION_KEYS: Record<string, string> = {
  await_host_runtime_start: "generated.confirmStartingOrResumingTheHostRuntimeFirst",
  keep_node_planned_for_prerequisites: "generated.keepPlannedUntilPrerequisiteFactsAndEvidenceAreAvailable",
};

/** The Host node ids whose step has words. */
export const HOST_NODE_IDS = Object.keys(HOST_NODE_ACTION_KEYS);

/** The shared next-action vocabulary's Host half (node ids plus the two non-node states). */
export const HOST_NEXT_ACTION_KEYS: Record<string, string> = {
  ...HOST_NODE_ACTION_KEYS,
  ...HOST_STATE_ACTION_KEYS,
};
