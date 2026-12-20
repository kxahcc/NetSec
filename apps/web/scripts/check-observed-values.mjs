// Observed target values are rendered through one empty-value rule, and platform
// protocol tokens are never projected as operator copy.
import fs from "node:fs";
import path from "node:path";

const srcRoot = path.resolve(process.cwd(), "src");
const shared = path.join(srcRoot, "product", "observed-value.ts");
const localeFiles = new Set([path.join(srcRoot, "i18n.tsx")]);
for (const entry of fs.readdirSync(path.join(srcRoot, "locales"))) {
  localeFiles.add(path.join(srcRoot, "locales", entry));
}
const failures = [];

if (!fs.existsSync(shared)) {
  failures.push("src/product/observed-value.ts is missing: nothing-observed has no single list");
} else {
  const source = fs.readFileSync(shared, "utf8");
  for (const name of ["observedText", "observedLabel", "replaceNothingObserved"]) {
    if (!new RegExp(`export function ${name}\\(`).test(source)) {
      failures.push(`src/product/observed-value.ts: ${name} is not exported`);
    }
  }
}

const assetsPage = path.join(srcRoot, "features", "assets", "AssetsPage.tsx");
if (!fs.existsSync(assetsPage)) {
  failures.push("src/features/assets/AssetsPage.tsx is missing");
} else if (!/from "\.\.\/\.\.\/product\/observed-value"/.test(fs.readFileSync(assetsPage, "utf8"))) {
  failures.push("AssetsPage.tsx: does not use the shared nothing-observed rule");
}

for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file) || file === shared || localeFiles.has(file)) continue;
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (/none[ _]observed/i.test(source)) {
    failures.push(`${relative}: spells out "none observed"; import it from product/observed-value`);
  }
  const isTypes = relative.startsWith(path.join("src", "types"));
  if (!isTypes && /web_coverage_summary/.test(source)) {
    failures.push(`${relative}: renders retired web_coverage_summary`);
  }
}

if (failures.length) {
  console.error(`observed value check failed (${failures.length}):`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}
console.log("observed value check passed: one empty-value rule, no retired platform projections.");

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
