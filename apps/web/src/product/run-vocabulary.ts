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
};

/**
 * Display names for the classes this build knows how to phrase.  Deliberately partial:
 * an entry here is a translation, not a judgement about what the class is.
 */
const CLASS_LABELS: Record<string, string> = {
  sqli: "obligations.class.sqli",
  xss: "obligations.class.xss",
  csrf: "obligations.class.csrf",
  ssrf: "obligations.class.ssrf",
  command_execution: "obligations.class.commandExecution",
  file_upload: "obligations.class.fileUpload",
  unrestricted_file_upload: "obligations.class.fileUpload",
  path_traversal: "obligations.class.pathTraversal",
  lfi: "obligations.class.pathTraversal",
  info_disclosure: "obligations.class.infoDisclosure",
  security_misconfiguration: "obligations.class.misconfiguration",
  open_redirect: "obligations.class.openRedirect",
  access_control: "obligations.class.accessControl",
  auth: "obligations.class.auth",
  session: "obligations.class.session",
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
 * The mapping layer records codes like `observation_not_recorded`; the board printed the code.
 * The phrases live here with the rest of the ledger vocabulary.
 */
const GAP_LABELS: Record<string, string> = {
  observation_not_recorded: "obligations.gap.observationNotRecorded",
  evidence_missing: "obligations.gap.evidenceMissing",
  not_attempted: "obligations.gap.notAttempted",
  blocked: "obligations.gap.blocked",
};

export function gapLabel(L: Localizer, token: string): string {
  const raw = String(token || "").trim();
  if (!raw) return "";
  const key = GAP_LABELS[raw.toLowerCase()];
  if (key) return L(key);
  return raw.replace(/[_-]+/g, " ");
}

/** The statuses in the order an operator reads them. */
export const OBLIGATION_STATUS_ORDER: readonly string[] = [
  "accepted",
  "refuted",
  "inconclusive",
  "not_attempted",
  "pending",
  "in_progress",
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
