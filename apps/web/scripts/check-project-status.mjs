// A project has one state and one name, and one place computes each.
//
// The bug this guards against: the project badge was derived from host-run counters, so a
// project with a single cancelled host run read "cancelled" while its own button still
// offered to cancel the project. Two sources answered the same question differently, and
// the operator could not tell which one to believe. The project name had four copies, which
// is how the same project gets spelled two ways in one session.
import fs from "node:fs";
import path from "node:path";

const srcRoot = path.resolve(process.cwd(), "src");
const definition = path.join(srcRoot, "product", "project-status.ts");
const failures = [];

if (!fs.existsSync(definition)) {
  failures.push("src/product/project-status.ts is missing: the project state has no single definition");
} else {
  const source = fs.readFileSync(definition, "utf8");
  if (!/export function projectStatus\(/.test(source)) {
    failures.push("src/product/project-status.ts: projectStatus is not exported from the shared module");
  }
  if (!/engagement\?\.cancelled/.test(source)) {
    failures.push("src/product/project-status.ts: the project's own lifecycle decision is not consulted");
  }
}

for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file)) continue;
  if (file === definition) continue;
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (/function\s+projectStatus\s*\(/.test(source)) {
    failures.push(`${relative}: defines projectStatus again; import it from product/project-status`);
  }
  if (
    file !== path.join(srcRoot, "product", "project-presentation.ts") &&
    /function\s+projectDisplayTitle\s*\(/.test(source)
  ) {
    failures.push(
      `${relative}: defines projectDisplayTitle again; import it from product/project-presentation`,
    );
  }
  if (/cancelled_host_run_count/.test(source)) {
    failures.push(
      `${relative}: derives project state from a host run counter; a host run is one conversation's fact, not the project's state`,
    );
  }
}

const presentationPath = path.join(srcRoot, "product", "project-presentation.ts");
if (!fs.existsSync(presentationPath)) {
  failures.push("src/product/project-presentation.ts is missing: the project name has no single definition");
} else if (!/export function projectDisplayTitle\(/.test(fs.readFileSync(presentationPath, "utf8"))) {
  failures.push("src/product/project-presentation.ts: projectDisplayTitle is not exported");
}

const workflowActionsPath = path.join(srcRoot, "app", "useEngagementWorkflowActions.ts");
if (!fs.existsSync(workflowActionsPath)) {
  failures.push("src/app/useEngagementWorkflowActions.ts is missing");
} else {
  const source = fs.readFileSync(workflowActionsPath, "utf8");
  for (const [functionName, scope] of [
    ["selectEngagementInPlace", "engagement"],
    ["selectMissionInPlace", "mission"],
    ["selectMission", "mission"],
  ]) {
    const start = source.indexOf(`async function ${functionName}(`);
    const next = start >= 0 ? source.indexOf("\n  async function ", start + 1) : -1;
    const body = start >= 0 ? source.slice(start, next >= 0 ? next : undefined) : "";
    if (!body.includes(`localState.setReportScope("${scope}")`)) {
      failures.push(
        `${path.relative(process.cwd(), workflowActionsPath)}: ${functionName} must synchronize reportScope to "${scope}"`,
      );
    }
  }
}

const localStatePath = path.join(srcRoot, "app", "useConsoleLocalState.ts");
if (!fs.existsSync(localStatePath)) {
  failures.push("src/app/useConsoleLocalState.ts is missing");
} else if (
  !fs
    .readFileSync(localStatePath, "utf8")
    .includes('if (reportScope === "mission" && !selectedMissionId)')
) {
  failures.push(
    "src/app/useConsoleLocalState.ts: a restored project must switch reportScope back to engagement",
  );
}

if (failures.length) {
  console.error(`project status check failed (${failures.length})`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log("project status check passed: one definition, no host-run counter reading the project.");

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
