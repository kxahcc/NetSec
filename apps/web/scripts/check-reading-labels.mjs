/**
 * Readings-panel contract (F56).
 *
 * The console used to show four hand-picked chips while the platform published
 * ~160 metrics, so the acceptance readings were API-only.  The curated panel must
 * not recreate that problem in a different shape: every curated key needs a human
 * label in BOTH locales, labels must come from the label map (never the raw key),
 * and the raw group must stay so nothing is dropped.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const componentPath = path.join(webRoot, "src", "components", "report-readings.tsx");
const labelsPath = path.join(webRoot, "src", "locales", "generated.ts");

const failures = [];
const component = fs.readFileSync(componentPath, "utf8");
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

/** Only the curated table counts: the panel also carries a map of *value* labels
 *  (protocol tokens it may receive as a reading's value), and those are not curated
 *  metric keys that need a group. */
function curatedBlock(source) {
  const start = source.indexOf("export const READING_LABEL_KEYS");
  if (start < 0) return "";
  const end = source.indexOf("\n};", start);
  return source.slice(start, end < 0 ? source.length : end);
}

const labels = new Map(
  [...curatedBlock(component).matchAll(/^\s*([a-z0-9_]+):\s*"(readings\.[A-Za-z0-9.]+)"/gm)].map(
    (match) => [match[1], match[2]],
  ),
);

if (labels.size < 40) {
  failures.push(`only ${labels.size} curated reading keys; the panel is meant to cover the acceptance groups`);
}
for (const [key, labelKey] of labels) {
  if (!zh.has(labelKey)) failures.push(`${key}: label ${labelKey} missing from GENERATED_ZH`);
  if (!en.has(labelKey)) failures.push(`${key}: label ${labelKey} missing from GENERATED_EN`);
}

const grouped = new Set(
  [...component.matchAll(/keys:\s*\[([\s\S]*?)\]/g)].flatMap((match) =>
    [...match[1].matchAll(/"([a-z0-9_]+)"/g)].map((item) => item[1]),
  ),
);
/**
 * The summary strip is a placement too.
 *
 * The panel answers "what did this run conclude, and what is missing" above the groups (review
 * 20), so the keys it shows are rendered readings; the rule stays "every curated key is placed
 * somewhere", and the summary must carry at least three of them or it is not the strip it claims
 * to be.
 */
const summary = (() => {
  const start = component.indexOf("const READING_SUMMARY");
  if (start < 0) return new Set();
  const end = component.indexOf("\n};", start);
  return new Set(
    [...component.slice(start, end < 0 ? component.length : end).matchAll(/key:\s*"([a-z0-9_]+)"/g)].map(
      (match) => match[1],
    ),
  );
})();
if (summary.size < 3) {
  failures.push(`the summary strip places only ${summary.size} reading(s); it is meant to lead the panel`);
}
for (const key of summary) {
  if (!labels.has(key)) failures.push(`${key}: shown in the summary strip but has no label key`);
}
const placed = new Set([...grouped, ...summary]);
for (const key of grouped) {
  if (!labels.has(key)) failures.push(`${key}: grouped in the panel but has no label key`);
}
for (const key of labels.keys()) {
  if (!placed.has(key)) failures.push(`${key}: has a label but is not placed in the panel`);
}

if (!/L\(READING_LABEL_KEYS\[/.test(component)) {
  failures.push("labels must come from READING_LABEL_KEYS, not from the raw metric key");
}
if (!/readings\.raw/.test(component)) {
  failures.push("the raw group is gone: metrics outside the curated groups must stay reachable");
}
// The raw tail is ~160 readings.  As a list it was a wall nobody could scan (the user's
// words: "重灾区"), so the rule is now that it is a table with paging, and it stays that
// way: a regression to a <ul> dump is the exact defect this file exists for.
if (!/<Table/.test(component)) {
  failures.push("the raw readings must render as a table");
}
// Paging comes from the shared hook (product/table-paging), which is the only pager that
// can actually change its page size -- see scripts/check-table-paging.mjs.
if (!/usePaging\(/.test(component)) {
  failures.push("the raw readings table must take its paging from product/table-paging");
}
if (/className="report-readings-raw"/.test(component)) {
  failures.push("the raw readings went back to a list; it must stay a paged table");
}
// The raw group is *supposed* to show the literal key (inside <code>); the rule
// is that the curated label cell never does.
if (!/report-readings-label">\{L\(READING_LABEL_KEYS\[key\]\)\}/.test(component)) {
  failures.push("the curated label cell must render L(READING_LABEL_KEYS[key])");
}
if (/report-readings-label[^>]*>\s*\{(key|metricKey)\}/.test(component)) {
  failures.push("the panel renders a raw metric key as a curated label");
}

/**
 * A reading is written in the shape the reading is.
 *
 * Measured 2026-09-21: the panel printed "总 token 1563914" while the deep-test board printed
 * the same fact as "1,563,914", and it printed "读取可解析率 1" right beside "读取成功 4" --
 * a 100% rate that reads as a count of one.  Both came from one `String(value)` on the number.
 * So: a curated key ending in `_ratio` goes through the percentage formatter, a count goes
 * through the console's count formatter, and a bare `String(value)` on a number is refused.
 */
const ratioKeys = [...labels.keys()].filter((key) => key.endsWith("_ratio"));
if (ratioKeys.length < 2) {
  failures.push(`only ${ratioKeys.length} curated ratio reading(s); this check would pass vacuously`);
}
if (!/key\.endsWith\("_ratio"\)/.test(component)) {
  failures.push("a curated `*_ratio` reading must be rendered as a percentage, not as its fraction");
}
if (!/formatPercent\(/.test(component)) {
  failures.push("the panel must use product/number-format's percentage formatter for ratios");
}
if (!/formatCount\(/.test(component)) {
  failures.push("the panel must use product/number-format's count formatter for counts");
}
// Only the curated formatter is checked: the raw table deliberately prints the published
// value (that is what "raw" means there), and it is the curated tile that must not.
const metricFormatter = (() => {
  const start = component.indexOf("function formatMetricValue");
  if (start < 0) return "";
  const end = component.indexOf("\n}", start);
  return component.slice(start, end < 0 ? component.length : end);
})();
if (!metricFormatter) {
  failures.push("the curated reading formatter is gone");
} else if (/String\(\s*value\s*\)/.test(metricFormatter)) {
  failures.push("formatMetricValue prints a number with String(value): a rate then reads as a count");
}

if (failures.length) {
  console.error("readings-panel contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `readings-panel contract: ok (${labels.size} curated keys, ${placed.size} placed (${grouped.size} in groups, ${summary.size} in the summary), zh+en labels present, raw group kept)`,
);
