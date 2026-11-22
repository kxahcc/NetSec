/**
 * One place that turns the run's internal vocabulary into words a reader sees.
 *
 * The ledger, the graph and the tools speak in protocol tokens (`not_attempted`,
 * `hypothesis`, `endpoint`, `command_execution`).  Those words are precise, and they
 * belong in the API, the export and the operator's evidence trail -- they are not what
 * someone reading the console should have to decode.  Before this module every surface
 * spelled them out raw ("not_attempted", "阶段二", `{"accepted":53,...}`), which is both
 * unfriendly and a lie about what the platform decided: a token printed next to a number
 * reads like a verdict.
 *
 * Two rules follow from that, and they are the reason this is one module rather than a
 * map next to each table:
 *
 * * a surface that shows a token renders it here, so a new surface cannot invent a second
 *   spelling of the same fact;
 * * the class table is a *display* fallback only.  When a producer supplies its own
 *   wording, that wording is what a reader sees -- the platform does not re-judge a class
 *   into "unknown" just because it is not in a table.
 */

import type { Localizer } from "../i18n";

/** Terminal states and the in-flight state of one obligation. */
const OBLIGATION_STATUS_LABELS: Record<string, string> = {
  accepted: "obligations.status.accepted",
  refuted: "obligations.status.refuted",
  inconclusive: "obligations.status.inconclusive",
  not_attempted: "obligations.status.notAttempted",
  pending: "obligations.status.pending",
  in_progress: "obligations.status.inProgress",
  testing: "obligations.status.testing",
  hypothesis: "obligations.status.hypothesis",
  open: "obligations.status.open",
  interrupted: "obligations.status.interrupted",
};

/** Where an obligation came from: the mapping layer, an observation, a lead, a verdict. */
const OBLIGATION_ORIGIN_LABELS: Record<string, string> = {
  enumeration: "obligations.origin.enumeration",
  observation: "obligations.origin.observation",
  hypothesis: "obligations.origin.hypothesis",
  judgement: "obligations.origin.judgement",
  selection: "obligations.origin.selection",
};

/** What kind of thing an obligation is about. */
const UNIT_KIND_LABELS: Record<string, string> = {
  endpoint: "obligations.unitKind.endpoint",
  input: "obligations.unitKind.input",
  asset: "obligations.unitKind.asset",
  service: "obligations.unitKind.service",
  component: "obligations.unitKind.component",
  credential: "obligations.unitKind.credential",
  code_unit: "obligations.unitKind.codeUnit",
  target: "obligations.unitKind.target",
  hypothesis: "obligations.unitKind.hypothesis",
};

/**
 * Display names for the platform's *protocol* class vocabulary.
 *
 * Two kinds of token reach this table and they need opposite treatment.  A token from the
 * platform's own fixed vocabulary (`class_vocabulary.VULNERABILITY_CLASS_VOCABULARY`,
 * the mapping layer's `CLASS_*` facts) is a name the platform chose: having no phrase for
 * it is our bug, and the console reading "command injection" in a Chinese page is that
 * bug.  A token the *model* invented is a name we must not overrule -- showing it as the
 * producer wrote it is honest, and re-labelling it "unclassified" would let the platform
 * decide that a class it has no phrase for is no class at all.
 *
 * So the table is complete for the first kind (a contract check enforces it against the
 * backend vocabulary) and falls through for the second.
 */
const CLASS_LABELS: Record<string, string> = {
  sqli: "obligations.class.sqli",
  xss: "obligations.class.xss",
  csrf: "obligations.class.csrf",
  ssrf: "obligations.class.ssrf",
  command_execution: "obligations.class.commandExecution",
  command_injection: "obligations.class.commandInjection",
  cmdi: "obligations.class.commandInjection",
  os_command_injection: "obligations.class.commandInjection",
  rce: "obligations.class.rce",
  file_upload: "obligations.class.fileUpload",
  unrestricted_file_upload: "obligations.class.fileUpload",
  upload: "obligations.class.fileUpload",
  path_traversal: "obligations.class.pathTraversal",
  directory_traversal: "obligations.class.pathTraversal",
  lfi: "obligations.class.pathTraversal",
  file_inclusion: "obligations.class.pathTraversal",
  info_disclosure: "obligations.class.infoDisclosure",
  integrity_impact: "obligations.class.integrityImpact",
  security_misconfiguration: "obligations.class.misconfiguration",
  open_redirect: "obligations.class.openRedirect",
  access_control: "obligations.class.accessControl",
  auth: "obligations.class.auth",
  auth_bypass: "obligations.class.authBypass",
  exposed_config: "obligations.class.exposedConfig",
  session: "obligations.class.session",
  brute_force: "obligations.class.bruteForce",
  default_credentials: "obligations.class.defaultCredentials",
  dos: "obligations.class.dos",
  known_cve: "obligations.class.knownCve",
  autoindex: "obligations.class.autoindex",
  captcha: "obligations.class.captcha",
  setup_unauth: "obligations.class.setupUnauth",
  weak_session: "obligations.class.weakSession",
  session_fixation: "obligations.class.sessionFixation",
  idor: "obligations.class.idor",
  bola: "obligations.class.bola",
  bopla: "obligations.class.bopla",
  ssti: "obligations.class.ssti",
  xxe: "obligations.class.xxe",
  deserialization: "obligations.class.deserialization",
  jwt: "obligations.class.jwt",
  jwt_none: "obligations.class.jwt",
  business_logic: "obligations.class.businessLogic",
  cors_misconfiguration: "obligations.class.corsMisconfiguration",
  clickjacking: "obligations.class.clickjacking",
  subdomain_takeover: "obligations.class.subdomainTakeover",
  secret_leak: "obligations.class.secretLeak",
  target_review: "obligations.class.targetReview",
  mass_assignment: "obligations.class.massAssignment",
  race_condition: "obligations.class.raceCondition",
  blind_sql_injection: "obligations.class.sqli",
  blind_sqli: "obligations.class.sqli",
  sql_injection: "obligations.class.sqli",
  dom_xss: "obligations.class.xss",
  reflected_xss: "obligations.class.xss",
  stored_xss: "obligations.class.xss",
  // The surface pseudo-classes.  They are inventory, not a vulnerability: the label says
  // what was *seen*, which is why they read as nouns rather than as weaknesses.
  technology: "obligations.class.technology",
  waf: "obligations.class.waf",
  cdn: "obligations.class.cdn",
  service: "obligations.class.serviceFact",
  port: "obligations.class.portFact",
  tls: "obligations.class.tls",
  headers: "obligations.class.headers",
  asset: "obligations.class.assetFact",
  endpoint: "obligations.class.endpointFact",
  url: "obligations.class.urlFact",
  content_discovery: "obligations.class.contentDiscovery",
  version: "obligations.class.versionFact",
  version_disclosure: "obligations.class.versionFact",
  exposure_signal: "obligations.class.exposureSignal",
  login_interface: "obligations.class.loginInterface",
  authentication_surface: "obligations.class.loginInterface",
  admin_interface: "obligations.class.adminInterface",
  api_endpoint: "obligations.class.apiEndpoint",
  info: "obligations.class.infoFact",
  surface_observation: "obligations.class.infoFact",
  unverified: "obligations.class.unverified",
  unknown: "obligations.class.unknownClass",
  unclassified: "obligations.class.unclassifiedClass",
  other: "obligations.class.otherClass",
  // The mapping phase's own facts about the surface (recon_obligations.CLASS_*).  They used to
  // fall through to the spaced-out token, so a Chinese console read "input exists".
  endpoint_exists: "obligations.class.endpointExists",
  // The mapping phase's own fact (recon_obligations.CLASS_ENDPOINT_REFERENCED): the run saw
  // the unit but never fetched it, so naming it "exists" read as a fact the phase had not
  // established -- and hid *which* work the next lane still owes.
  endpoint_referenced: "obligations.class.endpointReferenced",
  input_exists: "obligations.class.inputExists",
  input_referenced: "obligations.class.inputReferenced",
  asset_ownership: "obligations.class.assetOwnership",
  service_open: "obligations.class.serviceOpen",
  component_version: "obligations.class.componentVersion",
  credential_available: "obligations.class.credentialAvailable",
};

function lookup(
  L: Localizer,
  table: Record<string, string>,
  token: string,
  fallbackKey: string,
): string {
  const key = table[String(token || "").trim().toLowerCase()];
  return key ? L(key) : L(fallbackKey);
}

export function obligationStatusLabel(L: Localizer, status: string): string {
  return lookup(L, OBLIGATION_STATUS_LABELS, status, "obligations.status.other");
}

export function obligationOriginLabel(L: Localizer, origin: string): string {
  return lookup(L, OBLIGATION_ORIGIN_LABELS, origin, "obligations.origin.other");
}

export function unitKindLabel(L: Localizer, kind: string): string {
  return lookup(L, UNIT_KIND_LABELS, kind, "obligations.unitKind.other");
}

/**
 * How hard a channel looks to settle.
 *
 * The control plane's own enum (``channel_journal``'s ``tractability``).  The deep-test
 * page printed the token itself, so a Chinese console carried a bare "high" next to
 * "进行中"; the values are a closed set the platform owns, so they get phrases.
 */
const TRACTABILITY_LABELS: Record<string, string> = {
  high: "channel.tractability.high",
  medium: "channel.tractability.medium",
  low: "channel.tractability.low",
  intractable: "channel.tractability.intractable",
  unknown: "channel.tractability.unknown",
};

export function tractabilityLabel(L: Localizer, value: string): string {
  return lookup(L, TRACTABILITY_LABELS, value, "channel.tractability.unknown");
}

/**
 * Which lane a channel belongs to.
 *
 * Also a closed enum the platform owns (``channel_journal``'s ``kind``).  The card used
 * the worker label for it and fell through to the raw token, so the operator saw "web"
 * beside "进行中".
 */
const CHANNEL_KIND_LABELS: Record<string, string> = {
  web: "channel.kind.web",
  host: "channel.kind.host",
};

export function channelKindLabel(L: Localizer, value: string): string {
  return lookup(L, CHANNEL_KIND_LABELS, value, "channel.kind.other");
}

/**
 * Why the runtime last took control of a run.
 *
 * The runtime records a code; the console phrases it.  The producers used to write the
 * sentence themselves, with the run's identifier inside it ("initialize Host Mission
 * graph for host_asset_url_..._handoff_..."), so a Chinese console carried an English
 * sentence and an internal namespace.  An unknown value (an operator's own note, or an
 * event recorded before the codes existed) returns nothing here and the caller shows the
 * text with its identifiers masked.
 */
const CONTROL_REASON_LABELS: Record<string, string> = {
  production_graph_reached_host_stage: "host.recovery.reason.reachedHostStage",
  production_graph_reached_asm_depth: "host.recovery.reason.reachedMappingDepth",
  initialize_host_mission_graph: "host.recovery.reason.initializeHostMission",
  initialize_prepared_host_mission_graph: "host.recovery.reason.initializePreparedHostMission",
  activate_host_mission_graph: "host.recovery.reason.activateHostMission",
  resume_host_mission_from_checkpoint: "host.recovery.reason.resumeFromCheckpoint",
};

/**
 * The console's own default reason for a session control action.
 *
 * The console used to POST an English sentence ("operator paused runtime session from Web
 * console"), the platform recorded it as the task's next step and the pause card's reason, and
 * two console surfaces then guessed it back with substring rules -- the console writing prose to
 * itself and translating it (ledger C.150, domain D1).  It sends a code now.
 */
export const SESSION_CONTROL_REASON_LABELS: Record<string, string> = {
  operator_paused_runtime_session: "session.control.pauseReason",
  operator_continued_runtime_session: "session.control.continueReason",
  operator_forked_runtime_session: "session.control.forkReason",
  operator_cancelled_focus_task: "session.control.cancelTaskReason",
  operator_retried_focus_task: "session.control.retryTaskReason",
  operator_resumed_worker_pool: "session.control.resumePoolReason",
  operator_ticked_worker_pool: "session.control.tickPoolReason",
};

/** The words for a session-control code, or "" when the value is the operator's own text. */
export function sessionControlReasonLabel(L: Localizer, value: string): string {
  const key = SESSION_CONTROL_REASON_LABELS[String(value || "").trim().toLowerCase()];
  return key ? L(key) : "";
}

export function controlReasonLabel(L: Localizer, value: string): string {
  const key = CONTROL_REASON_LABELS[String(value || "").trim().toLowerCase()];
  return key ? L(key) : "";
}

/**
 * What an event's own narrative says.
 *
 * A producer that has something to add beyond the event's name publishes a code; the console
 * phrases it.  The runtime used to write the sentence itself, so a Chinese console carried
 * English ("Startup context reused and the Worker can proceed to the model call.") under a
 * Chinese heading.  Rows recorded before the codes existed keep the words they were written
 * with -- the platform did not choose them, and re-wording them would be inventing an event
 * that did not happen -- so an unrecognised value returns nothing here and the caller shows
 * the text as it stands.
 */
const RUN_SUMMARY_LABELS: Record<string, string> = {
  startup_context_assembling: "run.summary.startupContextAssembling",
  startup_context_reused: "run.summary.startupContextReused",
  startup_context_ready: "run.summary.startupContextReady",
  startup_context_failed: "run.summary.startupContextFailed",
};

/**
 * The sentences the platform wrote itself before these codes existed.
 *
 * The event ledger is append-only, so runs recorded before the change still carry English
 * prose -- and that prose is the platform's own, not the model's, so it is the platform's to
 * say again in the reader's language.  The set is closed and the guard below fails if the
 * control plane starts writing any of these sentences again: a new one has to be a code, so
 * this shim cannot grow with every event the platform invents.
 */
const RUN_SUMMARY_LEGACY_SENTENCES: Record<string, string> = {
  "Worker claimed the task and is assembling bounded startup context.":
    "run.summary.startupContextAssembling",
  "Startup context reused and the Worker can proceed to the model call.":
    "run.summary.startupContextReused",
  "Startup context is ready and the Worker can proceed to the model call.":
    "run.summary.startupContextReady",
  "Startup context assembly failed before the first model call.": "run.summary.startupContextFailed",
};

export function runSummaryLabel(L: Localizer, value: string): string {
  const raw = String(value || "").trim();
  const key = RUN_SUMMARY_LABELS[raw.toLowerCase()] || RUN_SUMMARY_LEGACY_SENTENCES[raw];
  return key ? L(key) : "";
}

/**
 * The platform's own tool-loop bookkeeping note.
 *
 * Every tool-loop turn records what the run does next, and the runtime writes that sentence
 * in the run's own language ("Continue the LLM tool loop with compact observations." /
 * "携带压缩后的观测结果继续 LLM 工具循环。").  It is a fact about the *run*, not about any
 * channel: the loop used to copy it into the ``next_action`` of every channel the turn
 * touched, so a channel list of sixteen rows read the same sentence sixteen times -- measured
 * on r25 (2026-09-21) -- while each row's own attempts and verdict differed.
 *
 * A surface whose subject is one channel must not present it as that channel's next step.
 * (The producer no longer copies it there; these are the values already in the journal.)
 */
const PLATFORM_LOOP_NOTES: readonly string[] = [
  "continue the llm tool loop with compact observations.",
  "携带压缩后的观测结果继续 llm 工具循环。",
];

export function isPlatformLoopNote(value: string | null | undefined): boolean {
  const normalized = String(value || "").trim().toLowerCase();
  return Boolean(normalized) && PLATFORM_LOOP_NOTES.includes(normalized);
}

/**
 * A class as a reader should see it.
 *
 * Known classes get their phrase.  Anything else is shown as the producer wrote it, with
 * separators spaced out so it reads as a name rather than as a database column --
 * never re-labelled as "unknown", because the platform does not get to decide that a
 * class it has no phrase for is no class at all.
 */
export function classLabel(L: Localizer, token: string): string {
  const raw = String(token || "").trim();
  if (!raw) return L("obligations.unclassified");
  const key = CLASS_LABELS[raw.toLowerCase()];
  if (key) return L(key);
  return raw.replace(/[_-]+/g, " ");
}

/**
 * Why an obligation has no evidence yet.
 *
 * Every code the *platform* can write must have a phrase here -- they are the ledger's own
 * vocabulary (`MISSING_*` in the control plane), and a missing phrase used to reach the
 * operator as the raw token ("platform judgement" in a Chinese console).  A contract check
 * compares this table against the backend's own constants, so a new code cannot ship
 * unlabelled.  A code that came from somewhere else still falls through to its own words,
 * which is the honest rendering for a name the platform did not choose.
 */
const GAP_LABELS: Record<string, string> = {
  observation_not_recorded: "obligations.gap.observationNotRecorded",
  evidence_missing: "obligations.gap.evidenceMissing",
  not_attempted: "obligations.gap.notAttempted",
  blocked: "obligations.gap.blocked",
  platform_judgement: "obligations.gap.platformJudgement",
  class_unstated: "obligations.gap.classUnstated",
  reason_unstated: "obligations.gap.reasonUnstated",
  reason: "obligations.gap.reason",
  evidence_ref: "obligations.gap.evidenceRef",
  target_bound_ref: "obligations.gap.targetBoundRef",
  counterexample: "obligations.gap.counterexample",
  verdict: "obligations.gap.verdict",
  baseline_pair: "obligations.gap.baselinePair",
  evidence_shape_unstated: "obligations.gap.evidenceShapeUnstated",
  evidence_shape_unrecognized: "obligations.gap.evidenceShapeUnrecognized",
  insufficient_evidence_shape: "obligations.gap.insufficientEvidenceShape",
  standards_table_unavailable: "obligations.gap.standardsTableUnavailable",
  sensitivity_rationale: "obligations.gap.sensitivityRationale",
  verdict_retry_budget_exhausted: "obligations.gap.verdictRetryBudgetExhausted",
  no_driver_at_retirement: "obligations.gap.noDriverAtRetirement",
  superseded_by_host_target_loop: "obligations.gap.supersededByHostTargetLoop",
  applicability_unreviewed: "obligations.gap.applicabilityUnreviewed",
  no_capability: "obligations.gap.noCapability",
  budget: "obligations.gap.budget",
  authorization: "obligations.gap.authorization",
  authenticated_variant: "obligations.gap.authenticatedVariant",
  raw_artifact: "obligations.gap.rawArtifact",
  state_change_readback: "obligations.gap.stateChangeReadback",
  write_forbidden: "obligations.gap.writeForbidden",
  input_point: "obligations.gap.inputPoint",
  counter_identity: "obligations.gap.counterIdentity",
  identity_pair: "obligations.gap.identityPair",
  narrowing_basis: "obligations.gap.narrowingBasis",
  narrowing_reason: "obligations.gap.narrowingReason",
  recommendation_basis: "obligations.gap.recommendationBasis",
  rejection_reason: "obligations.gap.rejectionReason",
  canary_registration: "obligations.gap.canaryRegistration",
};

export function gapLabel(L: Localizer, token: string): string {
  const raw = String(token || "").trim();
  if (!raw) return "";
  const key = GAP_LABELS[raw.toLowerCase()];
  if (key) return L(key);
  return raw.replace(/[_-]+/g, " ");
}

/**
 * Whether a gap entry is one of the platform's own codes.
 *
 * The ledger writes two different things under `missing`: its own codes (every one of them
 * has a phrase in `GAP_LABELS`) and, when the model's answer said why in its own words,
 * that sentence.  Measured on the first full acceptance run: the host page's gap column
 * carried an English sentence ("a request that actually exercises an auth bypass technique
 * against http://…") in a Chinese console, with no way to tell it apart from a code.
 * A code is one token; a sentence is what the model wrote, and it is shown as such.
 */
export function isGapCode(token: string): boolean {
  const raw = String(token || "").trim();
  if (!raw) return false;
  if (GAP_LABELS[raw.toLowerCase()]) return true;
  return !/\s/.test(raw) && raw.length <= 40;
}

/** The statuses in the order an operator reads them. */
export const OBLIGATION_STATUS_ORDER: readonly string[] = [
  "accepted",
  "refuted",
  "inconclusive",
  "not_attempted",
  "pending",
  "in_progress",
  "testing",
  "hypothesis",
  "open",
];

/** The origins in the order an operator reads them. */
export const OBLIGATION_ORIGIN_ORDER: readonly string[] = [
  "hypothesis",
  "enumeration",
  "observation",
  "judgement",
  "selection",
];

export function orderedTokens(
  counts: Record<string, number>,
  order: readonly string[],
): Array<[string, number]> {
  const seen = new Set(Object.keys(counts || {}));
  const ordered: Array<[string, number]> = [];
  for (const token of order) {
    if (seen.has(token)) {
      ordered.push([token, Number(counts[token] || 0)]);
      seen.delete(token);
    }
  }
  for (const token of [...seen].sort()) {
    ordered.push([token, Number(counts[token] || 0)]);
  }
  return ordered;
}
