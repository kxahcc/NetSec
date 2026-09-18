// Two rules about values the platform did not author:
//
// 1. "Nothing was observed" arrives spelled however the writer chose ("None", "none observed",
//    "n/a").  Every screen must decide that in one place, or the screen says "WAF: None" in a
//    Chinese interface and the `|| fallback` next to it never fires.
// 2. A reason the platform wrote for itself is not operator copy.  The mapping depth panel used
//    to print the run's own English sentence ("the run ended before this rung: the ASM run-agent
//    was released completed and no further claim advanced the ladder") whenever a reason code
//    had no translation yet, and the mapping module has codes that never had one.
import fs from "node:fs";
import path from "node:path";

const srcRoot = path.resolve(process.cwd(), "src");
const repoRoot = path.resolve(process.cwd(), "..", "..");
const shared = path.join(srcRoot, "product", "observed-value.ts");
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

const producers = [
  path.join(srcRoot, "components", "report-audit-board.tsx"),
  path.join(srcRoot, "features", "assets", "AssetsPage.tsx"),
];
for (const file of producers) {
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (!/from "\.\.\/(\.\.\/)?product\/observed-value"/.test(source)) {
    failures.push(`${relative}: does not use the shared nothing-observed rule`);
  }
}

const localeFiles = new Set([path.join(srcRoot, "i18n.tsx")]);
for (const entry of fs.readdirSync(path.join(srcRoot, "locales"))) {
  localeFiles.add(path.join(srcRoot, "locales", entry));
}

for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file) || file === shared || localeFiles.has(file)) continue;
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (/none[ _]observed/i.test(source)) {
    failures.push(`${relative}: spells out "none observed"; import it from product/observed-value`);
  }
  // A sentence the platform composed for itself is not this screen's copy: the coverage summary
  // field shipped "live 1 / no_response 0 / waf_blocked 0" straight onto a Chinese page.  Type
  // declarations are where the field is allowed to exist.
  const isTypes = relative.startsWith(path.join("src", "types"));
  if (!isTypes && /web_coverage_summary/.test(source)) {
    failures.push(
      `${relative}: renders web_coverage_summary; read the counts from flow_state.web_coverage instead`,
    );
  }
}

// Every reason code the mapping module can emit needs copy in both languages, and the panel
// must never fall back to the platform's own sentence.
const asmDepthSource = path.join(repoRoot, "services", "api", "netsec_control_plane", "asm_depth.py");
const localeSource = path.join(srcRoot, "locales", "asmDepth.ts");
const panelSource = path.join(srcRoot, "features", "assets", "AsmDepthPanel.tsx");

if (fs.existsSync(asmDepthSource) && fs.existsSync(localeSource)) {
  const emitted = new Set();
  for (const match of fs.readFileSync(asmDepthSource, "utf8").matchAll(/reason_code(?:=|":\s*)"([a-z0-9_]+)"/g)) {
    emitted.add(match[1]);
  }
  if (!emitted.size) {
    failures.push("asm_depth.py: no reason codes found; this guard would pass vacuously");
  }
  const locales = fs.readFileSync(localeSource, "utf8");
  const zh = locales.slice(locales.indexOf("ASM_DEPTH_ZH"), locales.indexOf("ASM_DEPTH_EN"));
  const en = locales.slice(locales.indexOf("ASM_DEPTH_EN"));
  for (const code of emitted) {
    // Gate reasons and channel reasons share the code vocabulary; a code needs copy in one of them.
    const known = (source) =>
      source.includes(`"asmDepth.reason.${code}"`) || source.includes(`"asmDepth.channelReason.${code}"`);
    if (!known(zh)) failures.push(`asmDepth.ts: no Chinese copy for reason code ${code}`);
    if (!known(en)) failures.push(`asmDepth.ts: no English copy for reason code ${code}`);
  }
}

// Every criteria code the panel can label needs copy in both languages.  `criteria_code` is
// the channel type the mapping module classified the unit as, and the panel's copy table only
// had the one code it met first: measured 2026-09-19, 12 distinct codes across 19 engagements
// and copy for one -- the other 11 read as "bounded probe" whatever they actually were.
const criteriaSource = path.join(srcRoot, "product", "asm-criteria.ts");
if (fs.existsSync(criteriaSource) && fs.existsSync(localeSource)) {
  const list = fs.readFileSync(criteriaSource, "utf8");
  const declared = [...list.matchAll(/^\s*"([a-z0-9_]+)",\s*$/gm)].map((match) => match[1]);
  if (!declared.length) {
    failures.push("asm-criteria.ts: no criteria codes declared; this check would pass vacuously");
  }
  const criteriaLocales = fs.readFileSync(localeSource, "utf8");
  const zhCriteria = criteriaLocales.slice(
    criteriaLocales.indexOf("ASM_DEPTH_ZH"),
    criteriaLocales.indexOf("ASM_DEPTH_EN"),
  );
  const enCriteria = criteriaLocales.slice(criteriaLocales.indexOf("ASM_DEPTH_EN"));
  for (const code of declared) {
    if (!zhCriteria.includes(`"asmDepth.criteria.${code}"`)) {
      failures.push(`asmDepth.ts: no Chinese criterion copy for ${code}`);
    }
    if (!enCriteria.includes(`"asmDepth.criteria.${code}"`)) {
      failures.push(`asmDepth.ts: no English criterion copy for ${code}`);
    }
  }
}

if (fs.existsSync(panelSource)) {
  const panel = fs.readFileSync(panelSource, "utf8");
  // The presence check (`gate.reason ? ...`) is fine; what must never happen is handing the
  // platform's own sentence to the screen as the value to display.
  if (/localizedOr\([^)]*\.reason\b/.test(panel) || /\{\s*(gate|row)\.reason\s*\}/.test(panel)) {
    failures.push(
      "AsmDepthPanel.tsx: falls back to the platform's own sentence; use the reason code and localised copy",
    );
  }
}

// A projection may publish a code for the console to say in words, but it must not publish the
// sentence.  Rendering `blockers[0]` / `recommended_actions[0]` straight into JSX is how an
// English platform sentence reached a Chinese screen (ledger C.53c).
for (const file of walk(srcRoot)) {
  if (!/\.(tsx|ts)$/.test(file) || localeFiles.has(file)) continue;
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (/\{flowState\.blockers\[0\]\}|\{flowState\?\.blockers\[0\]\}/.test(source) && !/flowBlockerLabel/.test(source)) {
    failures.push(`${relative}: renders a blocker code directly; use flowBlockerLabel from product/flow-messages`);
  }
  if (/flowState\?\.recommended_actions\[0\]/.test(source) && !/flowRecommendationLabel/.test(source)) {
    failures.push(
      `${relative}: renders a recommended-action code directly; use flowRecommendationLabel from product/flow-messages`,
    );
  }
}

if (failures.length) {
  console.error(`observed value check failed (${failures.length})`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log("observed value check passed: one nothing-observed list, no raw platform prose in the UI.");

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
