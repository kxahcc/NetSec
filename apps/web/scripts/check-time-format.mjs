/**
 * One timestamp format for the console.
 *
 * The defect this catches (measured 2026-09-20 in a real browser): the task centre rendered
 * "9/20/2026, 11:29:26 AM" beside Chinese copy, because `date.toLocaleString()` was called with
 * no locale and the *browser's* locale decided.  The same instant appeared in a third style in
 * the intelligence panel.  A bare `toLocale*` call is therefore a build failure: the console's
 * one formatter (`src/product/time-format.ts`) is the place where the format is decided.
 *
 * The second and third rules catch the same defect arriving by a different route: a table cell
 * that prints the payload's own ISO string because nobody formatted it.  Measured in the
 * evidence panel (2026-09-21), "留档时间" read `2026-09-20T04:16:31.572284Z` and "记录时间" the
 * same way -- no `toLocale*` call to blame, and therefore nothing the first rule could see.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const srcRoot = path.join(webRoot, "src");
const SKIP_DIRS = new Set(["node_modules", "dist", ".next", "build"]);
/** Calls that decide a format from the environment rather than from the console's setting. */
const BARE_LOCALE_CALL = /\btoLocale(String|DateString|TimeString)\s*\(\s*\)/g;
/** A table column keyed on a timestamp field. */
const TIMESTAMP_DATA_INDEX = /dataIndex:\s*"([A-Za-z0-9_]*(?:_at|At))"/g;
/**
 * A JSX expression that prints a timestamp-shaped property straight from the payload.
 *
 * Deliberately narrow: the whole expression is the property (`{event.created_at}`), so a
 * call that wraps it (`{formatTimestamp(event.created_at)}`) never matches, and neither does
 * unrelated code that happens to mention a `_at` field somewhere inside a block.
 */
const RAW_TIMESTAMP_INTERPOLATION =
  /(?<!\$)\{[ \t]*[A-Za-z_$][\w$]*(?:\??\.[\w$]+)*\.?[a-z0-9_]*_at[ \t]*\}/g;
/**
 * A timestamp cut to a character count instead of formatted.  Truncating an ISO instant
 * leaves an ISO instant ("2026-09-17T04:3…"), which is the defect, not a fix for it.
 */
const TRUNCATED_TIMESTAMP = /\bcompact\(\s*[^()]*_at\b[^()]*\)/g;
/** How far after `dataIndex` a column's own `render` is still the column's. */
const COLUMN_RENDER_WINDOW = 600;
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
  for (const match of text.matchAll(TIMESTAMP_DATA_INDEX)) {
    const line = text.slice(0, match.index).split("\n").length;
    const column = text.slice(match.index, match.index + COLUMN_RENDER_WINDOW);
    if (!column.includes("formatTimestamp(")) {
      failures.push(
        `${relative}:${line} renders the "${match[1]}" column without formatTimestamp, so the cell prints the payload's own ISO instant`,
      );
    }
  }
  for (const match of text.matchAll(RAW_TIMESTAMP_INTERPOLATION)) {
    if (match[0].includes("formatTimestamp(")) continue;
    const line = text.slice(0, match.index).split("\n").length;
    failures.push(
      `${relative}:${line} prints a timestamp field with no formatter: ${match[0].replace(/\s+/g, " ").slice(0, 80)}`,
    );
  }
  for (const match of text.matchAll(TRUNCATED_TIMESTAMP)) {
    const line = text.slice(0, match.index).split("\n").length;
    failures.push(
      `${relative}:${line} truncates a timestamp instead of formatting it: ${match[0].replace(/\s+/g, " ").slice(0, 80)}`,
    );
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
