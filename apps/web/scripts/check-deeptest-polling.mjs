import fs from "node:fs";
import path from "node:path";

const file = path.resolve("src/features/analytics/RuntimeV3AnalyticsPage.tsx");
const source = fs.readFileSync(file, "utf8");

if (!source.includes("runtimeV3Runs(100, engagementId)")) {
  throw new Error("Runtime analytics must load engagement-scoped Runtime V3 runs once per query.");
}
if (!source.includes("runtimeV3Run(selectedRunId)")) {
  throw new Error("Runtime analytics must fetch detailed evidence only for the selected run.");
}
for (const retired of ["api.channelJournal", "api.webTraffic", "api.engagementAnalytics"]) {
  if (source.includes(retired)) {
    throw new Error(`Runtime analytics must not depend on retired legacy API ${retired}.`);
  }
}
if (/setInterval\s*\(/.test(source)) {
  throw new Error("Runtime analytics must not implement ad-hoc setInterval polling; use the shared query cache.");
}

console.log(
  "runtime analytics polling contract: one shared run query, selected-run detail only, no legacy fan-out",
);
