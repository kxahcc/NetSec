/**
 * User-facing copy speaks about the subject, not about the interface.
 *
 * The defect this catches, in the user's words: "这一轮没有记录到通道之间的关系……所以这里不画。
 * 上方的通道清单才是这一轮的实情" reads like a developer explaining an implementation choice.
 * A reader does not care that we decided not to draw a graph; they care what the run found.
 *
 * The rule is deliberately a list of *phrases* rather than a heuristic: a phrase that
 * explains the interface's own reasoning ("the page will not…", "so it is not drawn here")
 * is always a defect, and a rule nobody can satisfy honestly gets disabled.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const labelsPath = path.join(webRoot, "src", "locales", "generated.ts");
const extraPaths = [
  "src/locales/asmDepth.ts",
  "src/locales/reviewLabels.ts",
  "src/locales/runtimeKnowledge.ts",
];

/** Phrases that always mean "we are explaining the UI to the user". */
const BANNED = [
  "页面不会",
  "页面将",
  "该页面",
  "所以这里不画",
  "所以不画",
  "这里不画",
  "原样展示",
  "避免任何读数被隐藏",
  "需要时再展开",
  "the page will not",
  "the page will",
  "so the graph is not drawn",
  "is not drawn here",
];

const failures = [];
for (const relative of ["src/locales/generated.ts", ...extraPaths]) {
  const file = path.join(webRoot, relative);
  if (!fs.existsSync(file)) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const phrase of BANNED) {
    if (text.includes(phrase)) {
      const line = text.split("\n").findIndex((item) => item.includes(phrase)) + 1;
      failures.push(`${relative}:${line}: copy explains the interface instead of the subject ("${phrase}")`);
    }
  }
}

if (failures.length) {
  console.error("user-copy voice contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(`user-copy voice contract: ok (${BANNED.length} phrases checked)`);
