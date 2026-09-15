/**
 * Stage naming contract.
 *
 * The operator kept seeing the same stage named differently on different pages
 * ("ASM" in one filter, "Recon" in another, "测绘" in a third).  The prefixes are
 * now declared once in `src/product/stage-labels.ts`; this guard fails the build
 * when a page hardcodes one instead of importing the helper.
 *
 * What counts as a violation: a *literal* stage prefix used as a label or as the
 * start of a title (`"Recon · ..."`, `'ASM'`, ...).  Mentioning the words in a
 * comment is fine, and the module that owns the list is skipped.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const srcRoot = path.join(webRoot, "src");
const owner = path.join(srcRoot, "product", "stage-labels.ts");

const LITERAL_PATTERNS = [
  /"Recon\s*·/,
  /'Recon\s*·/,
  /"Host\s*·/,
  /'Host\s*·/,
  /"Proj\s*·/,
  /'Proj\s*·/,
  /"ASM"/,
  /'ASM'/,
  /"Recon"/,
  /'Recon'/,
];

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walk(full));
      continue;
    }
    if (!/\.(ts|tsx)$/.test(entry.name)) continue;
    if (entry.name === "generated.ts") continue; // generated i18n catalogue
    if (full === owner) continue;
    out.push(full);
  }
  return out;
}

const failures = [];
for (const file of walk(srcRoot)) {
  const source = fs.readFileSync(file, "utf8");
  source.split(/\r?\n/).forEach((line, index) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) return;
    for (const pattern of LITERAL_PATTERNS) {
      if (pattern.test(line)) {
        failures.push(
          `${path.relative(webRoot, file)}:${index + 1}: hardcoded stage name — import from product/stage-labels.ts instead\n    ${trimmed.slice(0, 120)}`,
        );
        return;
      }
    }
  });
}

if (failures.length) {
  console.error("stage-label contract violations:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log("stage-label contract: ok");
