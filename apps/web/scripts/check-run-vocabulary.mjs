/**
 * Run-vocabulary contract.
 *
 * The console kept re-learning the same lesson: internal tokens leaked into what an
 * operator reads (`not_attempted`, `command_execution`, `{"accepted":53,...}`, "阶段二"),
 * and each time it was a *new* surface re-inventing the same rendering.  The vocabulary
 * is now declared once in `src/product/run-vocabulary.ts`, so this guard checks the two
 * halves that actually failed:
 *
 * 1. every token the vocabulary can render has a label in BOTH locales; and
 * 2. the surfaces that show those tokens render them through the module instead of
 *    printing the token (or a dictionary dump) themselves.
 * 3. the vocabulary *covers the platform's own vocabulary*.  Rule 1 only checked that
 *    whatever the module names has copy, so a table with four entries passed while the
 *    backend could write thirty codes -- and the four the table did not know reached the
 *    operator as raw tokens ("platform judgement" in a Chinese console, `command
 *    injection` in a Chinese table).  The platform's protocol vocabulary is a fixed list
 *    it owns (`MISSING_*`, the class vocabulary, the mapping layer's surface facts), so
 *    the table is checked against that list directly.
 *
 * It is deliberately a small rule about a small set of files: a guard that tries to
 * read the whole UI becomes a guard nobody can satisfy honestly.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const vocabularyPath = path.join(webRoot, "src", "product", "run-vocabulary.ts");
const labelsPath = path.join(webRoot, "src", "locales", "generated.ts");

const failures = [];
const vocabulary = fs.readFileSync(vocabularyPath, "utf8");
const labelsSource = fs.readFileSync(labelsPath, "utf8");

function localeKeys(startMarker, endMarker) {
  const start = labelsSource.indexOf(startMarker);
  if (start < 0) return new Set();
  const end = endMarker ? labelsSource.indexOf(endMarker, start) : labelsSource.length;
  const block = labelsSource.slice(start, end < 0 ? labelsSource.length : end);
  return new Set([...block.matchAll(/^\s*"([^"]+)"\s*:/gm)].map((match) => match[1]));
}

const zh = localeKeys("export const GENERATED_ZH", "export const GENERATED_EN");
const en = localeKeys("export const GENERATED_EN", "");

const repoRoot = path.resolve(webRoot, "..", "..");
const controlPlane = path.join(repoRoot, "services", "api", "netsec_control_plane");
const legacyRuntime = path.join(repoRoot, "tests", "fixtures", "netsec_legacy_v2_runtime");

/** The keys of one `const NAME: Record<string, string> = { ... };` table. */
function tableKeys(marker) {
  const start = vocabulary.indexOf(marker);
  if (start < 0) return new Set();
  const end = vocabulary.indexOf("};", start);
  const block = vocabulary.slice(start, end < 0 ? vocabulary.length : end);
  return new Set([...block.matchAll(/^\s*([a-z0-9_]+)\s*:/gm)].map((match) => match[1]));
}

const gapLabels = tableKeys("const GAP_LABELS");
const classLabels = tableKeys("const CLASS_LABELS");
const tractabilityLabels = tableKeys("const TRACTABILITY_LABELS");
const channelKindLabels = tableKeys("const CHANNEL_KIND_LABELS");

/** Every code the control plane can write, read from its own constants. */
function pythonMissingCodes() {
  const codes = new Set();
  for (const file of fs.readdirSync(controlPlane)) {
    if (!file.endsWith(".py")) continue;
    const source = fs.readFileSync(path.join(controlPlane, file), "utf8");
    for (const match of source.matchAll(/^MISSING_[A-Z0-9_]+\s*=\s*"([a-z0-9_]+)"/gm)) {
      codes.add(match[1]);
    }
  }
  return codes;
}

/** Every class token the control plane declares, from the one vocabulary module. */
function pythonClassTokens() {
  const source = fs.readFileSync(path.join(controlPlane, "class_vocabulary.py"), "utf8");
  const tokens = new Set();
  for (const table of ["OBSERVATION_CATEGORIES", "VULNERABILITY_CLASS_VOCABULARY"]) {
    const start = source.indexOf(`${table}:`);
    if (start < 0) continue;
    const block = source.slice(start, source.indexOf("\n)", start));
    for (const match of block.matchAll(/"([a-z0-9_]+)"/g)) tokens.add(match[1]);
  }
  const recon = fs.readFileSync(path.join(controlPlane, "recon_obligations.py"), "utf8");
  for (const match of recon.matchAll(/^CLASS_[A-Z0-9_]+\s*=\s*"([a-z0-9_]+)"/gm)) {
    tokens.add(match[1]);
  }
  return tokens;
}

const missingCodes = pythonMissingCodes();
const classTokens = pythonClassTokens();

/** The channel journal's own difficulty enum (a closed Literal in the control plane). */
function pythonTractabilityValues() {
  const source = fs.readFileSync(path.join(controlPlane, "channel_journal.py"), "utf8");
  const match = source.match(/tractability:\s*Literal\[([^\]]+)\]/);
  if (!match) return new Set();
  return new Set([...match[1].matchAll(/"([a-z0-9_]+)"/g)].map((entry) => entry[1]));
}

const tractabilityValues = pythonTractabilityValues();

/** The channel journal's lane enum (``kind``), also a closed Literal. */
function pythonChannelKinds() {
  const source = fs.readFileSync(path.join(controlPlane, "channel_journal.py"), "utf8");
  const match = source.match(/\bkind:\s*Literal\[([^\]]+)\]/);
  if (!match) return new Set();
  return new Set([...match[1].matchAll(/"([a-z0-9_]+)"/g)].map((entry) => entry[1]));
}

const channelKinds = pythonChannelKinds();

if (missingCodes.size < 20) {
  failures.push(`read only ${missingCodes.size} MISSING_* code(s) from the control plane; this check would pass vacuously`);
}
if (classTokens.size < 30) {
  failures.push(`read only ${classTokens.size} class token(s) from the control plane; this check would pass vacuously`);
}
for (const code of missingCodes) {
  if (!gapLabels.has(code)) {
    failures.push(`GAP_LABELS has no entry for the control plane's "${code}"; it would reach the operator as a raw token`);
  }
}
for (const token of classTokens) {
  if (!classLabels.has(token)) {
    failures.push(`CLASS_LABELS has no entry for the control plane's "${token}"; it would reach the operator as a raw token`);
  }
}
if (tractabilityValues.size < 3) {
  failures.push(`read only ${tractabilityValues.size} tractability value(s); this check would pass vacuously`);
}
for (const value of tractabilityValues) {
  if (!tractabilityLabels.has(value)) {
    failures.push(`TRACTABILITY_LABELS has no entry for the control plane's "${value}"; it would reach the operator as a raw token`);
  }
}
if (channelKinds.size < 2) {
  failures.push(`read only ${channelKinds.size} channel kind(s); this check would pass vacuously`);
}
for (const kind of channelKinds) {
  if (!channelKindLabels.has(kind)) {
    failures.push(`CHANNEL_KIND_LABELS has no entry for the control plane's "${kind}"; it would reach the operator as a raw token`);
  }
}

/**
 * A Host checkpoint records the graph node it was taken at, so the console's phase table has
 * to name every node the platform's graphs declare.  It did not: a run on the obligation
 * graph was stamped with `decide`, and the checkpoint trail read "decide · 步骤 8" in a
 * Chinese panel.  The graph publishes its own node list (``OBLIGATION_GRAPH_NODES``), so the
 * table is checked against that list rather than against a copy that can drift.
 */
const phaseTablePath = path.join(webRoot, "src", "components", "host-run-readings.ts");
const phaseTableSource = fs.readFileSync(phaseTablePath, "utf8");

function hostPhaseKeys() {
  const start = phaseTableSource.indexOf("const HOST_PHASE_LABELS");
  if (start < 0) return new Set();
  const end = phaseTableSource.indexOf("\n};", start);
  const block = phaseTableSource.slice(start, end < 0 ? phaseTableSource.length : end);
  return new Set([...block.matchAll(/^\s*([a-z0-9_]+)\s*:/gm)].map((match) => match[1]));
}

function obligationGraphNodes() {
  const specPath = path.join(
    repoRoot,
    "services",
    "agent-framework",
    "netsec_agent_framework",
    "obligation_graph_spec.py",
  );
  if (!fs.existsSync(specPath)) return new Set();
  const source = fs.readFileSync(specPath, "utf8");
  // The node list is written with the module's own constants (``ENUMERATE``, ...), so the
  // names are resolved from their declarations rather than assumed to be literals.
  const constants = new Map();
  for (const match of source.matchAll(/^([A-Z][A-Z0-9_]*)\s*=\s*"([a-z0-9_]+)"/gm)) {
    constants.set(match[1], match[2]);
  }
  const match = source.match(/OBLIGATION_GRAPH_NODES[^=]*=\s*\(([^)]*)\)/);
  if (!match) return new Set();
  const nodes = new Set();
  for (const entry of match[1].split(",")) {
    const name = entry.trim();
    if (constants.has(name)) nodes.add(constants.get(name));
  }
  return nodes;
}

const hostPhases = hostPhaseKeys();
const graphNodes = obligationGraphNodes();
if (hostPhases.size < 20) {
  failures.push(`read only ${hostPhases.size} Host phase label(s); this check would pass vacuously`);
}
if (graphNodes.size < 5) {
  failures.push(`read only ${graphNodes.size} obligation-graph node(s); this check would pass vacuously`);
}
for (const node of graphNodes) {
  if (!hostPhases.has(node)) {
    failures.push(
      `HOST_PHASE_LABELS has no entry for the graph's "${node}"; a checkpoint taken there would print the node id`,
    );
  }
}

// Every label key the vocabulary names, from all of its tables.
const labelKeys = new Set(
  [...vocabulary.matchAll(/"([a-z][A-Za-z0-9.]*\.[A-Za-z0-9.]+)"/g)]
    .map((match) => match[1])
    .filter(
      (key) =>
        key.startsWith("obligations.") ||
        key.startsWith("channel.") ||
        key.startsWith("host.recovery.reason.") ||
        key.startsWith("run.summary."),
    ),
);

if (labelKeys.size < 20) {
  failures.push(`only ${labelKeys.size} vocabulary label keys; the tables are meant to cover the run's vocabulary`);
}
for (const key of labelKeys) {
  if (!zh.has(key)) failures.push(`${key}: missing from GENERATED_ZH`);
  if (!en.has(key)) failures.push(`${key}: missing from GENERATED_EN`);
}

// The regression suite and the playbooks are named by ids the backend owns, and the
// console shows the label for that id.  A label keyed by a *stale* id is invisible: the
// row falls back to whatever name the fixture itself carries, which is how two rows of a
// Chinese console read "DVWA SQL injection (login bypass)" and "WordPress user
// enumeration" while the third -- whose id happened to match -- read Chinese.
const reviewLabelsPath = path.join(webRoot, "src", "locales", "reviewLabels.ts");
const reviewSource = fs.readFileSync(reviewLabelsPath, "utf8");

function reviewKeys(marker, endMarker) {
  const start = reviewSource.indexOf(marker);
  if (start < 0) return new Set();
  // An empty end marker means "to the end of the file"; ``indexOf("")`` would answer 0.
  const end = endMarker ? reviewSource.indexOf(endMarker, start) : reviewSource.length;
  const block = reviewSource.slice(start, end < 0 ? reviewSource.length : end);
  return new Set([...block.matchAll(/^\s*"([^"]+)"\s*:/gm)].map((match) => match[1]));
}

const reviewZh = reviewKeys("export const REVIEW_ZH", "export const REVIEW_EN");
const reviewEn = reviewKeys("export const REVIEW_EN", "");
const namedThings = [];

const playbooksPath = path.join(repoRoot, "configs", "playbooks.json");
if (fs.existsSync(playbooksPath)) {
  let playbooks = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(playbooksPath, "utf8"));
    playbooks = Array.isArray(parsed) ? parsed : parsed.playbooks || [];
  } catch (error) {
    failures.push(`configs/playbooks.json could not be parsed: ${error.message}`);
  }
  for (const item of playbooks) {
    if (item && item.playbook_id) {
      namedThings.push([`deepTest.playbook.${item.playbook_id}`, "configs/playbooks.json"]);
    }
  }
}

const casesPath = path.join(repoRoot, "tests", "fixtures", "regression-suite.yaml");
if (fs.existsSync(casesPath)) {
  for (const match of fs.readFileSync(casesPath, "utf8").matchAll(/^\s*-\s*case_id:\s*(\S+)/gm)) {
    namedThings.push([`deepTest.regression.${match[1]}`, "tests/fixtures/regression-suite.yaml"]);
  }
}

if (namedThings.length < 4) {
  failures.push(
    `read only ${namedThings.length} playbook/regression id(s) from the repo; this check would pass vacuously`,
  );
}
for (const [key, where] of namedThings) {
  if (!reviewZh.has(key)) {
    failures.push(`${key} (${where}): no Chinese label, so the console prints the fixture's own name`);
  }
  if (!reviewEn.has(key)) {
    failures.push(`${key} (${where}): no English label`);
  }
}

// A control reason is a code the console phrases.  A sentence assembled here, with the
// run's identifier inside it, reaches the console as English prose carrying an internal
// namespace -- and the reader is told what the runtime did in words nobody chose for them.
const controlReasonOffenders = [];
const controlPlaneSources = new Map();
for (const file of fs.readdirSync(controlPlane)) {
  if (!file.endsWith(".py")) continue;
  const source = fs.readFileSync(path.join(controlPlane, file), "utf8");
  controlPlaneSources.set(file, source);
  for (const match of source.matchAll(/reason=f"([^"\n]*)"/g)) {
    if (/\{[^}]*\b(id|run_id|graph_run|host_run)\b[^}]*\}/i.test(match[1])) {
      controlReasonOffenders.push(`${file}: reason=f"${match[1]}"`);
    }
  }
}
if (controlReasonOffenders.length) {
  failures.push(
    "a control reason interpolates a run identifier; publish a code and let the console phrase it: " +
      controlReasonOffenders.join(" | "),
  );
}

/**
 * V2 ``summary_code`` payload writers are retired with the V2 execution surface. Runtime V3
 * publishes typed ``RunEventType`` and ``TerminationReason`` values instead. The four V2
 * labels remain in the console only so historical runs stay readable; they are closed and
 * cannot silently grow back into a second model/platform vocabulary.
 */
const RETIRED_RUN_SUMMARY_CODES = new Set([
  "startup_context_assembling",
  "startup_context_reused",
  "startup_context_ready",
  "startup_context_failed",
]);
const runSummaryLabels = tableKeys("const RUN_SUMMARY_LABELS");
if (runSummaryLabels.size !== RETIRED_RUN_SUMMARY_CODES.size) {
  failures.push(
    `expected ${RETIRED_RUN_SUMMARY_CODES.size} retired V2 summary label(s), read ${runSummaryLabels.size}`,
  );
}
for (const code of RETIRED_RUN_SUMMARY_CODES) {
  if (!runSummaryLabels.has(code)) {
    failures.push(
      `RUN_SUMMARY_LABELS lost retired V2 summary code "${code}"; historical runs would lose their phrase`,
    );
  }
}
for (const code of runSummaryLabels) {
  if (!RETIRED_RUN_SUMMARY_CODES.has(code)) {
    failures.push(
      `RUN_SUMMARY_LABELS added "${code}" without retiring the V2 summary-code boundary`,
    );
  }
}
for (const [file, source] of controlPlaneSources) {
  if (source.includes('"summary_code":')) {
    failures.push(
      `${file} writes a V2 summary_code payload again; Runtime V3 must use typed RunEventType and TerminationReason`,
    );
  }
}

/**
 * The console keeps a shim for the English sentences the platform wrote before these codes
 * existed, so a run recorded back then does not read as English in a Chinese console.  The
 * shim is closed: a sentence that comes back into the control plane is a regression, and the
 * fix is to publish a code rather than to add another translation.
 */
function legacySummarySentences() {
  const start = vocabulary.indexOf("const RUN_SUMMARY_LEGACY_SENTENCES");
  if (start < 0) return [];
  const end = vocabulary.indexOf("\n};", start);
  const block = vocabulary.slice(start, end < 0 ? vocabulary.length : end);
  return [...block.matchAll(/^\s*"((?:\\.|[^"\\])+)"\s*:/gm)].map((match) =>
    JSON.parse(`"${match[1]}"`),
  );
}

const legacySentences = legacySummarySentences();
if (legacySentences.length < 3) {
  failures.push(
    `read only ${legacySentences.length} legacy summary sentence(s); this check would pass vacuously`,
  );
}

/**
 * The platform's own tool-loop note, recognized so a per-channel surface can refuse it.
 *
 * The note belongs to the run, and the runtime still writes it (that is correct -- the run's
 * own next action really is "continue the loop").  What must not happen is a *channel* card
 * presenting it as that channel's next step, which is how sixteen channels came to read the
 * same sentence.  Two things are checked: the recognized set is not stale (each sentence
 * still exists in the control plane, so a reworded note fails the build), and the deep-test
 * channel card asks the predicate instead of deciding for itself.
 */
function platformLoopNotes() {
  const start = vocabulary.indexOf("const PLATFORM_LOOP_NOTES");
  if (start < 0) return [];
  const end = vocabulary.indexOf("\n];", start);
  const block = vocabulary.slice(start, end < 0 ? vocabulary.length : end);
  return [...block.matchAll(/"((?:\\.|[^"\\])+)"/g)].map((match) => JSON.parse(`"${match[1]}"`));
}

const loopNotes = platformLoopNotes();
if (loopNotes.length < 2) {
  failures.push(
    `read only ${loopNotes.length} platform loop note(s); this check would pass vacuously`,
  );
}
for (const note of loopNotes) {
  const legacySources = fs.readdirSync(legacyRuntime)
    .filter((file) => file.endsWith(".py"))
    .map((file) => fs.readFileSync(path.join(legacyRuntime, file), "utf8"));
  const known = [...controlPlaneSources.values(), ...legacySources]
    .some((source) => source.toLowerCase().includes(note.toLowerCase()));
  if (!known) {
    failures.push(
      `PLATFORM_LOOP_NOTES names "${note}", which no control-plane source writes any more; the check is stale`,
    );
  }
}
const legacyDeepTestPage = path.join(webRoot, "src", "features", "deeptest", "DeepTestPage.tsx");
if (fs.existsSync(legacyDeepTestPage)) {
  failures.push(
    "the legacy channel/canary dashboard returned at src/features/deeptest/DeepTestPage.tsx; analytics must consume Runtime V3 runs only",
  );
}
const analyticsPage = path.join(
  webRoot,
  "src",
  "features",
  "analytics",
  "RuntimeV3AnalyticsPage.tsx",
);
if (!fs.existsSync(analyticsPage)) {
  failures.push("src/features/analytics/RuntimeV3AnalyticsPage.tsx is missing");
} else {
  const analyticsSource = fs.readFileSync(analyticsPage, "utf8");
  for (const helper of [
    "runtimeV3StatusLabel",
    "runtimeV3ReportStatusLabel",
    "runtimeV3TaskTypeLabel",
  ]) {
    if (!analyticsSource.includes(helper)) {
      failures.push(
        `RuntimeV3AnalyticsPage.tsx must render run vocabulary through ${helper}`,
      );
    }
  }
}

/**
 * Evidence types, named by the console.
 *
 * The evidence explorer's own table named two types the contract does not have and missed
 * three it does, so the most common row of all -- `raw_output` -- was titled with its own
 * token: measured on r25 (2026-09-21), a Chinese console listed rows headed "raw output".
 * The contract declares the closed set; this compares the table against it, in both
 * directions, and requires copy for every label it names.
 */
function contractEvidenceTypes() {
  const modelsPath = path.join(
    repoRoot,
    "packages",
    "contracts",
    "netsec_v2_contracts",
    "models.py",
  );
  if (!fs.existsSync(modelsPath)) return new Set();
  const source = fs.readFileSync(modelsPath, "utf8");
  const start = source.indexOf("class EvidenceType(StrEnum):");
  if (start < 0) return new Set();
  // The block ends at the next class: a blank-line scan depends on the file's line endings,
  // and reading past the enum's end silently pulled in the approval decisions beside it.
  const tail = source.slice(start);
  const end = tail.search(/\r?\nclass /);
  const block = tail.slice(0, end < 0 ? tail.length : end);
  return new Set([...block.matchAll(/=\s*"([a-z0-9_]+)"/g)].map((match) => match[1]));
}

const evidenceTypeTable = (() => {
  const boardPath = path.join(webRoot, "src", "components", "report-audit-board.tsx");
  const source = fs.readFileSync(boardPath, "utf8");
  const start = source.indexOf("function evidenceTypeLabel");
  if (start < 0) return new Map();
  const end = source.indexOf("\n}", start);
  const block = source.slice(start, end < 0 ? source.length : end);
  return new Map(
    [...block.matchAll(/^\s*([a-z0-9_]+):\s*"([^"]+)"/gm)].map((match) => [match[1], match[2]]),
  );
})();

const contractTypes = contractEvidenceTypes();
if (contractTypes.size < 8) {
  failures.push(`read only ${contractTypes.size} evidence type(s) from the contract; this check would pass vacuously`);
}
for (const type of contractTypes) {
  if (!evidenceTypeTable.has(type)) {
    failures.push(`evidenceTypeLabel has no entry for the contract's "${type}"; the row would be titled with the token`);
  }
}
for (const [type, labelKey] of evidenceTypeTable) {
  if (!contractTypes.has(type)) {
    failures.push(`evidenceTypeLabel names "${type}", which the contract's EvidenceType does not declare`);
  }
  if (!zh.has(labelKey)) failures.push(`${labelKey} (for evidence type ${type}): missing from GENERATED_ZH`);
  if (!en.has(labelKey)) failures.push(`${labelKey} (for evidence type ${type}): missing from GENERATED_EN`);
}

/**
 * The worker pool's desired state, as the console names it.
 *
 * `disabled` was missing from the table, so the maintenance badge read "维护执行 disabled" in
 * a Chinese console (measured 2026-09-21); the table also carried three states this field
 * cannot hold.  The control plane declares the closed set as a Literal.
 */
function workerPoolStates() {
  const modelsPath = path.join(repoRoot, "services", "api", "netsec_control_plane", "app_models.py");
  if (!fs.existsSync(modelsPath)) return new Set();
  const source = fs.readFileSync(modelsPath, "utf8");
  const match = source.match(/desired_state:\s*Literal\[([^\]]+)\]/);
  if (!match) return new Set();
  return new Set([...match[1].matchAll(/"([a-z0-9_]+)"/g)].map((entry) => entry[1]));
}

const workerPoolStateTable = (() => {
  const cockpitPath = path.join(webRoot, "src", "components", "session-cockpit.tsx");
  const source = fs.readFileSync(cockpitPath, "utf8");
  const start = source.indexOf("function executionStateLabel");
  if (start < 0) return new Map();
  const end = source.indexOf("\n}", start);
  const block = source.slice(start, end < 0 ? source.length : end);
  return new Map(
    [...block.matchAll(/^\s*([a-z0-9_]+):\s*"([^"]+)"/gm)].map((match) => [match[1], match[2]]),
  );
})();

const poolStates = workerPoolStates();
if (poolStates.size < 3) {
  failures.push(`read only ${poolStates.size} worker-pool state(s); this check would pass vacuously`);
}
for (const state of poolStates) {
  if (!workerPoolStateTable.has(state)) {
    failures.push(`executionStateLabel has no entry for the worker pool's "${state}"; the badge would print the token`);
  }
}
for (const [state, labelKey] of workerPoolStateTable) {
  if (!poolStates.has(state)) {
    failures.push(`executionStateLabel names "${state}", which desired_state cannot hold`);
  }
  if (!zh.has(labelKey)) failures.push(`${labelKey} (for worker-pool state ${state}): missing from GENERATED_ZH`);
  if (!en.has(labelKey)) failures.push(`${labelKey} (for worker-pool state ${state}): missing from GENERATED_EN`);
}

for (const [file, source] of controlPlaneSources) {
  for (const sentence of legacySentences) {
    if (source.includes(sentence)) {
      failures.push(
        `${file} writes the summary sentence "${sentence}" again; publish a summary code and let the console phrase it`,
      );
    }
  }
}

/** Surfaces that show the run's vocabulary, and what they must do instead of guessing. */
// One map for tool names, too.  `agent-conversation-labels` kept a second table, so a tool
// could be named two ways: the deep-test trace printed the id title-cased ("Ffuf Content
// Discovery") because that copy had no entry while `product/tool-labels.ts` did.
const conversationLabels = path.join(webRoot, "src", "components", "agent-conversation-labels.ts");
const conversationSource = fs.readFileSync(conversationLabels, "utf8");
if (/tool\.label\.[a-z_]/.test(conversationSource)) {
  failures.push(
    "src/components/agent-conversation-labels.ts declares its own tool-name table; tool names live in product/tool-labels.ts only",
  );
}
if (!/export \{ toolLabel \} from "\.\.\/product\/tool-labels"/.test(conversationSource)) {
  failures.push("src/components/agent-conversation-labels.ts must read toolLabel from product/tool-labels");
}

const toolLabelsSource = path.join(webRoot, "src", "product", "tool-labels.ts");
const toolLabels = fs.readFileSync(toolLabelsSource, "utf8");
const toolNameKeys = new Set(
  [...(toolLabels.match(/const TOOL_NAME_KEYS[\s\S]*?\n\};/) || [""])[0].matchAll(/^\s*([a-z0-9_]+)\s*:/gm)].map(
    (match) => match[1],
  ),
);
if (toolNameKeys.size < 30) {
  failures.push(`product/tool-labels.ts names only ${toolNameKeys.size} tool(s); this check would pass vacuously`);
}

const surfaces = [
  {
    file: path.join(webRoot, "src", "components", "obligation-board.tsx"),
    mustUse: ["classLabel(", "obligationStatusLabel(", "obligationOriginLabel(", "unitKindLabel("],
  },
];

for (const surface of surfaces) {
  const source = fs.readFileSync(surface.file, "utf8");
  const name = path.relative(webRoot, surface.file);
  if (!/from "\.\.\/product\/run-vocabulary"/.test(source)) {
    failures.push(`${name}: must render the run's vocabulary through product/run-vocabulary`);
  }
  for (const helper of surface.mustUse) {
    if (!source.includes(helper)) failures.push(`${name}: must render tokens with ${helper})`);
  }
  // A dictionary printed next to a number is the shape that started this: it reads like a
  // verdict and it is the same fact the labelled chips already state.
  if (/JSON\.stringify\(/.test(source)) {
    failures.push(`${name}: must not print a raw dictionary of ledger counts`);
  }
  // And the raw token must not be the fallback a reader sees.
  if (/<Tag>\{value\}<\/Tag>/.test(source) || />\s*\{value \|\| "-"\}\s*</.test(source)) {
    failures.push(`${name}: must not render a raw protocol token as its own label`);
  }
}

if (failures.length) {
  console.error("run-vocabulary contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `run-vocabulary contract: ok (${labelKeys.size} labels in zh+en, ${surfaces.length} surface(s) rendering through the module)`,
);
