import fs from "node:fs";
import path from "node:path";

const file = path.resolve("src/features/deeptest/DeepTestPage.tsx");
const source = fs.readFileSync(file, "utf8");

const playbookCalls = source.match(/api\.playbooks\(\)/g)?.length ?? 0;
if (playbookCalls !== 1) {
  throw new Error(`DeepTestPage must load static playbooks once, found ${playbookCalls} call(s).`);
}

const eventPollStart = source.indexOf("const timer = window.setInterval(async () =>");
const eventPollEnd = source.indexOf("}, 10000);", eventPollStart);
if (eventPollStart < 0 || eventPollEnd < 0) {
  throw new Error("DeepTestPage event polling block was not found.");
}

const eventPollBlock = source.slice(eventPollStart, eventPollEnd);
if (eventPollBlock.includes("setRefreshToken")) {
  throw new Error("Event polling must update its cursor without triggering a full workbench refresh.");
}

console.log("deep-test polling contract: static catalogs load once; event polling does not fan out full refreshes");
