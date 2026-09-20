/**
 * One number format for the console.
 *
 * The defect this catches (measured 2026-09-21 in a real browser): the deep-test overview row
 * printed the run's total token count as `1563914` while the panel below it printed
 * `1,563,914` -- the same fact, two readings, one page.  Every count now goes through
 * `src/product/number-format.ts`, so a `toLocaleString` call anywhere else is a build failure.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const srcRoot = path.join(webRoot, "src");
const SKIP_DIRS = new Set(["node_modules", "dist", ".next", "build"]);
const GROUPING_CALL = /\btoLocaleString\s*\(/g;
const ALLOWED = new Set([path.join("src", "product", "number-format.ts").replace(/\\/g, "/")]);

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (/\.(ts|tsx)$/.test(entry.name)) out.push(full);
  }
  return out;
}

const failures = [];
for (const file of walk(srcRoot)) {
  const relative = path.relative(webRoot, file).replace(/\\/g, "/");
  if (ALLOWED.has(relative)) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const match of text.matchAll(GROUPING_CALL)) {
    const line = text.slice(0, match.index).split("\n").length;
    failures.push(`${relative}:${line} formats a number itself; use product/number-format`);
  }
}

for (const allowed of ALLOWED) {
  if (!fs.existsSync(path.join(webRoot, allowed.replace(/\//g, path.sep)))) {
    failures.push(`the console's one number formatter is missing: ${allowed}`);
  }
}

if (failures.length) {
  console.error("number format contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(`number format: no bare toLocaleString calls in ${walk(srcRoot).length} files`);
