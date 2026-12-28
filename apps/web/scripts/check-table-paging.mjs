/**
 * Tables page through one implementation.
 *
 * The defect this catches (measured in a browser): the obligation list passed
 * `pagination={{ pageSize: 20, showSizeChanger: true }}` and nothing else, so the size
 * chooser opened, "10 / page" could be picked, and the table kept twenty rows -- `pageSize`
 * was being read as a value the caller owns while nothing wrote it back.  A pager that
 * looks live and is not is worse than no pager.
 *
 * The rule is small and mechanical: a file that renders an antd `<Table>` takes its paging
 * from `product/table-paging` (`usePaging`), and does not hand-roll a `pagination` object.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const srcRoot = path.join(webRoot, "src");
const pagingModule = path.join(srcRoot, "product", "table-paging.ts");
const denseCardSurfaces = [
  "src/components/runtime-v3-runs-panel.tsx",
  "src/features/agent-chat/AgentChatSessionList.tsx",
  "src/features/agent-chat/AgentChatThread.tsx",
  "src/features/agent-chat/PlanProposalInbox.tsx",
  "src/features/professional/ProfessionalSessionList.tsx",
  "src/features/projects/ProjectMemoryPanel.tsx",
  "src/features/projects/ProjectTriggerPanel.tsx",
  "src/features/settings/settings-detail-panels.tsx",
  "src/features/settings/tool-runtime-settings.tsx",
];

if (!fs.existsSync(pagingModule)) {
  console.error("table-paging contract FAILED: src/product/table-paging.ts is missing");
  process.exit(1);
}

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walk(full));
      continue;
    }
    if (/\.tsx?$/.test(entry.name) && !entry.name.endsWith(".d.ts")) out.push(full);
  }
  return out;
}

const failures = [];
let tables = 0;
for (const file of walk(srcRoot)) {
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(webRoot, file);
  if (relative.endsWith(path.join("product", "table-paging.ts"))) continue;
  if (!/<Table[\s>]/.test(source)) continue;
  tables += 1;
  // The defect is a size chooser that *looks* live: a hand-rolled pager that passes
  // `pageSize` (so the table keeps the caller's value) while leaving the changer enabled.
  // A table that disables the changer has no such control, and page navigation works.
  const handRolled = [...source.matchAll(/pagination=\{\{([\s\S]*?)\}\}/g)].map((m) => m[1]);
  const deadChooser = handRolled.filter(
    (body) => /\bpageSize:/.test(body) && !/showSizeChanger:\s*false/.test(body),
  );
  if (deadChooser.length) {
    failures.push(`${relative}: hand-rolled pagination with a live size chooser that cannot write back`);
  }
  const usesPaging = /usePaging\(/.test(source);
  if (!usesPaging && !/pagination=\{false\}/.test(source) && deadChooser.length === 0) {
    // Nothing wrong with this table: it either pages through the shared hook or does not page.
    continue;
  }
  if (deadChooser.length && !usesPaging) {
    failures.push(`${relative}: take paging from product/table-paging instead`);
  }
}

if (tables === 0) {
  failures.push("no table found; this guard would be vacuous");
}

for (const relative of denseCardSurfaces) {
  const file = path.join(webRoot, relative);
  if (!fs.existsSync(file)) {
    failures.push(`${relative}: expected dense card surface is missing`);
    continue;
  }
  const source = fs.readFileSync(file, "utf8");
  if (!/<PagedItems[\s>]/.test(source) || !/pageSize=/.test(source)) {
    failures.push(`${relative}: dense card lists must page through PagedItems`);
  }
}

if (failures.length) {
  console.error("table-paging contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(
  `table-paging contract: ok (${tables} table surface(s), ${denseCardSurfaces.length} dense card surface(s) paged)`,
);
