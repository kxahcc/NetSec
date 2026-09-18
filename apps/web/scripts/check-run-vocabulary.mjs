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

// Every label key the vocabulary names, from all of its tables.
const labelKeys = new Set(
  [...vocabulary.matchAll(/"([a-z][A-Za-z0-9.]*\.[A-Za-z0-9.]+)"/g)]
    .map((match) => match[1])
    .filter((key) => key.startsWith("obligations.")),
);

if (labelKeys.size < 20) {
  failures.push(`only ${labelKeys.size} vocabulary label keys; the tables are meant to cover the run's vocabulary`);
}
for (const key of labelKeys) {
  if (!zh.has(key)) failures.push(`${key}: missing from GENERATED_ZH`);
  if (!en.has(key)) failures.push(`${key}: missing from GENERATED_EN`);
}

/** Surfaces that show the run's vocabulary, and what they must do instead of guessing. */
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
