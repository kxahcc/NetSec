/**
 * One timestamp format for the console.
 *
 * The defect this catches (measured 2026-09-20 in a real browser): the task centre rendered
 * "9/20/2026, 11:29:26 AM" beside Chinese copy, because `date.toLocaleString()` was called with
 * no locale and the *browser's* locale decided.  The same instant appeared in a third style in
 * the intelligence panel.  A bare `toLocale*` call is therefore a build failure: the console's
 * one formatter (`src/product/time-format.ts`) is the place where the format is decided.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const srcRoot = path.join(webRoot, "src");
const SKIP_DIRS = new Set(["node_modules", "dist", ".next", "build"]);
/** Calls that decide a format from the environment rather than from the console's setting. */
const BARE_LOCALE_CALL = /\btoLocale(String|DateString|TimeString)\s*\(\s*\)/g;
const ALLOWED = new Set([path.join("src", "product", "time-format.ts")]);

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
  const text = fs.readFileSync(file, "utf8");
  for (const match of text.matchAll(BARE_LOCALE_CALL)) {
    const line = text.slice(0, match.index).split("\n").length;
    failures.push(`${relative}:${line} calls ${match[0].trim()} with no locale`);
  }
}
if (failures.length) {
  console.error(
    "Timestamps must go through src/product/time-format.ts (a bare toLocale* call lets the "
      + "browser's locale decide, which is how a Chinese console printed US times):\n  "
      + failures.join("\n  "),
  );
  process.exit(1);
}
for (const allowed of ALLOWED) {
  if (!fs.existsSync(path.join(webRoot, allowed))) {
    console.error(`the console's one time formatter is missing: ${allowed}`);
    process.exit(1);
  }
}
console.log(`time format: no bare toLocale* calls in ${walk(srcRoot).length} files`);
