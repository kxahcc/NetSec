/** Runtime V3 operator-copy contract. */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const labelsPath = path.join(webRoot, "src", "components", "agent-conversation-labels.ts");
const formatPath = path.join(webRoot, "src", "components", "runtime-v3-format.ts");
const i18nPath = path.join(webRoot, "src", "i18n.tsx");

const labels = fs.readFileSync(labelsPath, "utf8");
const format = fs.readFileSync(formatPath, "utf8");
const i18n = fs.readFileSync(i18nPath, "utf8").replace(/\r\n/g, "\n");
const failures = [];

for (const name of ["eventTypeLabel", "actorLabel", "statusLabel"]) {
  if (!new RegExp(`export function ${name}\\(`).test(labels)) {
    failures.push(`agent-conversation-labels.ts: ${name}() is missing`);
  }
}
if (!labels.includes("runtimeV3.event.${token}")) {
  failures.push("agent-conversation-labels.ts: event labels must resolve through runtimeV3.event.* keys");
}
if (!labels.includes("runtimeV3.status.${token}") || !labels.includes("runtimeV3.terminal.${token}")) {
  failures.push("agent-conversation-labels.ts: status labels must resolve through Runtime V3 status/terminal keys");
}
if (!/export function runtimeV3StatusLabel\(/.test(format) || !/export function runtimeV3EventLabel\(/.test(format)) {
  failures.push("runtime-v3-format.ts: the shared Runtime V3 label formatter is incomplete");
}

function dictionary(name) {
  const start = i18n.indexOf(`"${name}": {`);
  const next = name === "zh-CN" ? i18n.indexOf('"en-US": {', start) : i18n.length;
  const block = i18n.slice(start, next);
  return new Map(
    [...block.matchAll(/^\s*"([^"]+)"\s*:\s*"((?:\\.|[^"\\])*)"/gm)].map((match) => [match[1], match[2]]),
  );
}

const zh = dictionary("zh-CN");
const en = dictionary("en-US");
const runtimeZh = new Set([...zh.keys()].filter((key) => key.startsWith("runtimeV3.")));
const runtimeEn = new Set([...en.keys()].filter((key) => key.startsWith("runtimeV3.")));
if (runtimeZh.size < 40 || runtimeEn.size < 40) {
  failures.push("Runtime V3 locale catalogue is unexpectedly small; this check would pass vacuously");
}
for (const key of runtimeZh) {
  if (!runtimeEn.has(key)) failures.push(`en-US: missing ${key}`);
}
for (const key of runtimeEn) {
  if (!runtimeZh.has(key)) failures.push(`zh-CN: missing ${key}`);
}
for (const key of [
  "runtimeV3.event.run_created",
  "runtimeV3.event.model_decision",
  "runtimeV3.event.tool_completed",
  "runtimeV3.event.evaluator_feedback",
  "runtimeV3.status.running",
  "runtimeV3.status.succeeded",
  "runtimeV3.terminal.evaluator_accepted",
  "runtimeV3.terminal.budget_exhausted",
]) {
  if (!zh.has(key) || !en.has(key)) failures.push(`missing bilingual Runtime V3 label: ${key}`);
}

if (failures.length) {
  console.error(`Runtime V3 label contract failed (${failures.length}):`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}
console.log(`Runtime V3 label contract: ok (${runtimeZh.size} bilingual keys).`);
