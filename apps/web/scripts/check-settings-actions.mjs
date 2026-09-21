/**
 * System-status next-step contract: the producer sends codes, the console owns the words.
 *
 * Why this guard exists.  `_system_status_recommended_actions()` used to return finished
 * English sentences and `settingsActionLabel()` translated them by matching the sentence --
 * so the reader's language depended on a regex, and the one sentence with no rule (the
 * all-checks-passed line) reached a Chinese screen verbatim.  `flow_state.recommended_actions`
 * had already moved to codes, with `tests/unit/test_flow_state_codes.py` guarding the shape.
 *
 * This checks the two halves that actually failed, in one place:
 *
 * 1. every `actions.append("...")` in the producer is a code (no spaces, single token) and
 *    is listed in `SYSTEM_STATUS_ACTION_CODES`;
 * 2. every code has a label key in `SETTINGS_ACTION_LABELS`, and that key exists in BOTH
 *    locales; and the table names no code the producer no longer emits.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const repoRoot = path.resolve(webRoot, "..", "..");
const producerPath = path.join(repoRoot, "services", "api", "netsec_control_plane", "app_helpers.py");
const readinessPath = path.join(repoRoot, "services", "api", "netsec_control_plane", "readiness.py");
const preflightPath = path.join(
  repoRoot,
  "services",
  "api",
  "netsec_control_plane",
  "worker_pool_service_preflight.py",
);
const tablePath = path.join(webRoot, "src", "features", "settings", "settings-action-codes.ts");
const labelsPath = path.join(webRoot, "src", "i18n.tsx");

const failures = [];
const producer = fs.readFileSync(producerPath, "utf8");
const readiness = fs.readFileSync(readinessPath, "utf8").replace(/\r\n/g, "\n");
const preflight = fs.readFileSync(preflightPath, "utf8").replace(/\r\n/g, "\n");
const table = fs.readFileSync(tablePath, "utf8");
// Line endings are not a fact about this contract: a CRLF checkout must pass the same
// check as an LF one.
const labels = fs.readFileSync(labelsPath, "utf8").replace(/\r\n/g, "\n");

function declaredCodes() {
  const start = producer.indexOf("SYSTEM_STATUS_ACTION_CODES");
  if (start < 0) return null;
  const end = producer.indexOf(")", producer.indexOf("= (", start));
  const block = producer.slice(start, end < 0 ? producer.length : end);
  return new Set([...block.matchAll(/"([a-z0-9_]+)"/g)].map((match) => match[1]));
}

/**
 * The readiness module's own remediation codes, declared next to the checks that use them.
 * Its `remediation="..."` values are the other producer this table serves: deployment advice
 * about the platform itself, shown in the readiness and audit surfaces.
 */
function declaredCodesIn(source, constName) {
  const start = source.indexOf(constName);
  if (start < 0) return null;
  const end = source.indexOf(")", source.indexOf("= (", start));
  const block = source.slice(start, end < 0 ? source.length : end);
  const declared = [...block.matchAll(/"([a-z0-9_]+)"/g)].map((match) => match[1]);
  // One code, one entry: a tuple listed twice hides behind the set this builds.
  const seen = new Set();
  for (const code of declared) {
    if (seen.has(code)) failures.push(`readiness.py declares ${code} twice in ${constName}`);
    seen.add(code);
  }
  return seen;
}

const systemCodes = declaredCodes();
const readinessCodes = declaredCodesIn(readiness, "READINESS_REMEDIATION_CODES");
const readinessSummaryCodes = declaredCodesIn(readiness, "READINESS_SUMMARY_CODES");
const readinessTitleCodes = declaredCodesIn(readiness, "READINESS_TITLE_CODES");
const preflightCodes = declaredCodesIn(preflight, "PREFLIGHT_SERVICE_CODES");
const codes = new Set([
  ...(systemCodes ?? []),
  ...(readinessCodes ?? []),
  ...(readinessSummaryCodes ?? []),
  ...(readinessTitleCodes ?? []),
  ...(preflightCodes ?? []),
]);
if (!systemCodes || systemCodes.size === 0) {
  failures.push("app_helpers.py declares no SYSTEM_STATUS_ACTION_CODES");
}
if (!readinessCodes || readinessCodes.size === 0) {
  failures.push("readiness.py declares no READINESS_REMEDIATION_CODES");
}
if (!readinessSummaryCodes || readinessSummaryCodes.size === 0) {
  // The summary half is written positionally, so its *values* are checked by
  // tests/guard/test_the_readiness_strings_are_codes.py; here the declaration is what counts.
  failures.push("readiness.py declares no READINESS_SUMMARY_CODES");
}
if (!readinessTitleCodes || readinessTitleCodes.size === 0) {
  failures.push("readiness.py declares no READINESS_TITLE_CODES");
}
if (!preflightCodes || preflightCodes.size === 0) {
  failures.push("worker_pool_service_preflight.py declares no PREFLIGHT_SERVICE_CODES");
}
/**
 * The preflight writes its facts into check summaries (keyword or dict) and its advice into
 * `remediation`; every literal of either kind must be one of its declared codes.
 */
const preflightLiterals = [
  ...preflight.matchAll(/(?:summary|remediation)["']?\s*[:=]\s*\(?\s*(?:f)?["']([^"']*)["']/g),
].map((match) => match[1]);
if (preflightLiterals.length === 0) {
  failures.push("worker_pool_service_preflight.py publishes no check literal -- vacuous scan");
}
for (const value of preflightLiterals) {
  const head = value.split(":")[0].trim();
  if (!preflightCodes?.has(value) && !preflightCodes?.has(head)) {
    failures.push(`the preflight publishes ${JSON.stringify(value)}, which it does not declare`);
  }
}

/** Every `remediation="..."` literal readiness.py writes must be one of its declared codes. */
const readinessLiterals = [...readiness.matchAll(/remediation=\(?\s*"([^"]*)"\s*\)?/g)].map(
  (match) => match[1],
);
if (readinessLiterals.length === 0) {
  failures.push("readiness.py publishes no remediation literal -- the scan would be vacuous");
}
for (const value of readinessLiterals) {
  if (!readinessCodes?.has(value)) {
    failures.push(`readiness.py publishes ${JSON.stringify(value)}, which it does not declare`);
  }
  if (value.includes(" ") || value !== value.trim()) {
    failures.push(`readiness.py publishes a sentence, not a code: ${JSON.stringify(value)}`);
  }
}

/**
 * The dispatch-decision helper returns the value its caller records as `remediation`, so its
 * literals are the same output point -- a return statement is not less of a producer than a
 * keyword argument (that gap is exactly how one sentence survived the first pass).
 */
const helperStart = readiness.indexOf("def _dispatch_decision_remediation(");
const helperEnd = readiness.indexOf("\ndef ", helperStart + 1);
const helperBody =
  helperStart < 0 ? "" : readiness.slice(helperStart, helperEnd < 0 ? readiness.length : helperEnd);
if (!helperBody) {
  failures.push("_dispatch_decision_remediation was not found in readiness.py");
}
for (const match of helperBody.matchAll(/return\s+(?:str\([^)]*\)\s*or\s+)?"([^"]*)"/g)) {
  const value = match[1];
  if (!readinessCodes?.has(value)) {
    failures.push(`the dispatch decision returns ${JSON.stringify(value)}, which is not declared`);
  }
}

/**
 * The literals *this* producer appends, so a sentence cannot slip back in.  Scoped to the
 * one function: other producers in the same module append sentences on purpose (a repair
 * hint the operator reads in the failure card), and a whole-file scan would report them.
 */
const functionStart = producer.indexOf("def _system_status_recommended_actions(");
const nextDef = producer.indexOf("\ndef ", functionStart + 1);
const producerBody =
  functionStart < 0
    ? ""
    : producer.slice(functionStart, nextDef < 0 ? producer.length : nextDef);
if (!producerBody) {
  failures.push("_system_status_recommended_actions was not found in app_helpers.py");
}
const appended = [
  ...producerBody.matchAll(/actions\.append\(\s*"([^"]*)"\s*\)/g),
].map((match) => match[1]);
if (appended.length === 0) {
  failures.push("the producer appends no literal action -- the scan would be vacuous");
}
for (const value of appended) {
  if (!codes?.has(value)) {
    failures.push(`the producer appends ${JSON.stringify(value)}, which is not a declared code`);
  }
  if (value.includes(" ") || value !== value.trim()) {
    failures.push(`the producer appends a sentence, not a code: ${JSON.stringify(value)}`);
  }
}

/** code -> label key, from the console's own table. */
const tableRows = [...table.matchAll(/^\s*([a-z0-9_]+):\s*"([^"]+)"/gm)].map((match) => [
  match[1],
  match[2],
]);
const tableEntries = new Map(tableRows);
if (tableEntries.size === 0) {
  failures.push("settings-action-codes.ts maps no code to a label key");
}
/**
 * One code, one key -- twice in the same object is a second source for one fact, and the
 * later line silently wins.  (Seen on 2026-09-21: a code added by two slices at once.)
 */
if (tableEntries.size !== tableRows.length) {
  const seen = new Set();
  for (const [code] of tableRows) {
    if (seen.has(code)) failures.push(`settings-action-codes.ts lists ${code} twice`);
    seen.add(code);
  }
}
for (const code of codes ?? []) {
  if (!tableEntries.has(code)) {
    failures.push(`the console has no label for the code ${code}`);
  }
}
for (const code of tableEntries.keys()) {
  if (codes && !codes.has(code)) {
    failures.push(`the console maps ${code}, which the producer no longer emits`);
  }
}

/**
 * The two locale blocks, sliced from the dictionary that owns them.
 *
 * The markers have to be searched *after* `const DICTIONARY`: `"en-US"` also appears in the
 * `export type Locale` line at the top of the file, and searching from zero made the "en" range
 * swallow the Chinese block -- which is how a duplicate-key check reports keys that are not
 * duplicated at all.
 */
function localeRange(name) {
  const dictionary = labels.indexOf("const DICTIONARY: Record<Locale, Record<string, string>>");
  const start = labels.indexOf(`"${name}": {`, dictionary);
  if (dictionary < 0 || start < 0) return null;
  const end = labels.indexOf("\n  },", start);
  return { start, end: end < 0 ? labels.length : end };
}

function localeKeyList(name) {
  const range = localeRange(name);
  if (!range) return [];
  const block = labels.slice(range.start, range.end);
  return [...block.matchAll(/^\s*"([^"]+)"\s*:/gm)].map((match) => match[1]);
}

function localeKeys(name) {
  return new Set(localeKeyList(name));
}

const zhMarker = localeRange("zh-CN");
const enMarker = localeRange("en-US");
if (!zhMarker || !enMarker) {
  failures.push("i18n.tsx does not declare both locale dictionaries");
}
for (const [name, keys] of [
  ["zh", localeKeyList("zh-CN")],
  ["en", localeKeyList("en-US")],
]) {
  const unique = new Set(keys);
  if (unique.size !== keys.length) {
    const seen = new Set();
    for (const key of keys) {
      if (seen.has(key)) failures.push(`the ${name} dictionary lists ${key} twice`);
      seen.add(key);
    }
  }
}

const zh = localeKeys("zh-CN");
const en = localeKeys("en-US");
for (const key of tableEntries.values()) {
  if (!zh.has(key)) failures.push(`${key}: missing from the zh dictionary`);
  if (!en.has(key)) failures.push(`${key}: missing from the en dictionary`);
}

if (failures.length) {
  console.error("settings-actions contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `settings-actions contract: ok (${codes.size} codes from 3 producers, ${tableEntries.size} label key(s), zh+en)`,
);
