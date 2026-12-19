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

// Mission/session state belongs to the runtime status vocabulary, not the
// settings connector vocabulary. Reusing the latter through a generic
// `shortStatusLabel` prop is how `budget_exhausted` leaked raw onto the Host
// task card while the sidebar correctly said "预算已耗尽".
const projectTasksPath = path.join(srcRoot, "features", "project-tasks", "ProjectTasksPage.tsx");
if (!fs.existsSync(projectTasksPath)) {
  failures.push("src/features/project-tasks/ProjectTasksPage.tsx is missing");
} else {
  const source = fs.readFileSync(projectTasksPath, "utf8");
  if (/shortStatusLabel/.test(source)) {
    failures.push(
      "src/features/project-tasks/ProjectTasksPage.tsx: run status must use runtimeV3StatusLabel, not settings shortStatusLabel",
    );
  }
  if (!source.includes("RuntimeV3RunPanel")) {
    failures.push(
      "src/features/project-tasks/ProjectTasksPage.tsx: project tasks must render the canonical RuntimeV3RunPanel",
    );
  }
  if (!source.includes("productApi.getProjectTasks")) {
    failures.push(
      "src/features/project-tasks/ProjectTasksPage.tsx: project tasks must consume the project-scoped product API",
    );
  }
}

const statusVocabularyPath = path.join(srcRoot, "components", "agent-conversation-labels.ts");
if (!fs.existsSync(statusVocabularyPath)) {
  failures.push("src/components/agent-conversation-labels.ts is missing");
} else {
  const source = fs.readFileSync(statusVocabularyPath, "utf8");
  const start = source.indexOf("export function statusLabel(");
  const end = start >= 0 ? source.indexOf("\nexport function ", start + 1) : -1;
  const statusBody = start >= 0 ? source.slice(start, end >= 0 ? end : undefined) : "";
  for (const status of [
    "budget_exhausted",
    "token_budget_exhausted",
    "tool_budget_exhausted",
    "engagement_uncached_budget_exhausted",
  ]) {
    if (!statusBody.includes(`${status}: L("generated.budgetExhausted")`)) {
      failures.push(
        `src/components/agent-conversation-labels.ts: statusLabel is missing localized ${status}`,
      );
    }
  }
}

if (failures.length) {
  console.error(`project status check failed (${failures.length})`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log("project status check passed: one project definition and runtime status labels.");

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
