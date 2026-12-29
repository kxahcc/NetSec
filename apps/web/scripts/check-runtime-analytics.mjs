/** Runtime V3 analytics must use project-scoped, cache-backed queries. */
import fs from "node:fs";
import path from "node:path";

const file = path.resolve("src/features/analytics/RuntimeV3AnalyticsPage.tsx");
const source = fs.readFileSync(file, "utf8");

if (!source.includes("api.runtimeV3Runs(100, projectId)")) {
  throw new Error("Runtime analytics must load project-scoped Runtime V3 runs once per query.");
}
// The selected-run ViewModel must use the current interface locale so generated
// evidence summaries stay consistent with the surrounding chrome.
if (!source.includes("api.runtimeV3Run(selectedRunId, locale)")) {
  throw new Error("Runtime analytics must fetch detailed evidence for the selected run in the current UI locale.");
}
for (const retired of ["api.channelJournal", "api.webTraffic", "api.engagementAnalytics", "engagementId"]) {
  if (source.includes(retired)) {
    throw new Error(`Runtime analytics must not depend on retired identifier ${retired}.`);
  }
}
if (/setInterval\s*\(/.test(source)) {
  throw new Error("Runtime analytics must use the shared query cache instead of ad-hoc setInterval polling.");
}

console.log("runtime analytics contract: project-scoped run query, selected-run detail only, no legacy fan-out");
