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
for (const key of grouped) {
  if (!labels.has(key)) failures.push(`${key}: grouped in the panel but has no label key`);
}
for (const key of labels.keys()) {
  if (!grouped.has(key)) failures.push(`${key}: has a label but is not placed in a group`);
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

if (failures.length) {
  console.error("readings-panel contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `readings-panel contract: ok (${labels.size} curated keys, ${grouped.size} placed, zh+en labels present, raw group kept)`,
);
