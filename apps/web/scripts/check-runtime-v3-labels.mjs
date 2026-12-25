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

function source(relative) {
  return fs.readFileSync(path.join(webRoot, relative), "utf8");
}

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
if (!/export function runtimeV3ActionKindLabel\(/.test(format)) {
  failures.push("runtime-v3-format.ts: runtimeV3ActionKindLabel() is missing");
}
for (const name of [
  "runtimeV3ActionStatusLabel",
  "runtimeV3VerdictStatusLabel",
  "runtimeV3ObservationStatusLabel",
  "runtimeV3ObservationStatusTone",
  "runtimeV3PresetLabel",
  "runtimeV3TargetContextLabel",
  "runtimeV3ContinuityModeLabel",
  "runtimeV3CoverageSurfaceLabel",
]) {
  if (!new RegExp(`export function ${name}\\(`).test(format)) {
    failures.push(`runtime-v3-format.ts: ${name}() is missing`);
  }
}
const runPanel = source("src/components/runtime-v3-run-panel.tsx");
for (const [snippet, label] of [
  ["runtimeV3ActionKindLabel(L, item.kind)", "action kind"],
  ["runtimeV3ActionStatusLabel(L, item.status)", "action status"],
  ["runtimeV3ObservationStatusLabel(L, item.status)", "observation status"],
  ["runtimeV3VerdictStatusLabel(L, verdict.status)", "verdict status"],
]) {
  if (!runPanel.includes(snippet)) {
    failures.push(`runtime-v3-run-panel.tsx: ${label} must use the shared label formatter`);
  }
}
const evidenceDrawer = source("src/components/evidence-drawer.tsx");
if (!evidenceDrawer.includes("runtimeV3ObservationKindLabel(L") || !evidenceDrawer.includes("runtimeV3ObservationStatusLabel(L") || !evidenceDrawer.includes("runtimeV3MediaTypeLabel(L")) {
  failures.push("evidence-drawer.tsx: evidence kind/status must use shared Runtime V3 label formatters");
}
if (/>\s*Observation\s*</.test(evidenceDrawer)) {
  failures.push("evidence-drawer.tsx: untranslated Observation label remains");
}
const professionalForm = source("src/features/professional/ProfessionalTaskForm.tsx");
const professionalFields = source("src/features/professional/ProfessionalAdvancedTaskFields.tsx");
if (!professionalForm.includes("ProfessionalAdvancedTaskFields")) {
  failures.push("ProfessionalTaskForm.tsx: advanced execution fields component must stay connected");
}
if (!professionalFields.includes("runtimeV3EnvironmentKindLabel(L, item.kind)")) {
  failures.push("ProfessionalAdvancedTaskFields.tsx: environment kind must use the shared label formatter");
}
if (!professionalFields.includes("runtimeV3EnvironmentProfileLabel(L, item.profile_id)")) {
  failures.push("ProfessionalAdvancedTaskFields.tsx: environment profile must use the shared label formatter");
}
const proofChain = source("src/components/proof-chain-viewer.tsx");
if (!proofChain.includes("runtimeV3ObservationKindLabel(L") || !proofChain.includes("runtimeV3VerdictStatusLabel(L") || !proofChain.includes("runtimeV3MediaTypeLabel(L")) {
  failures.push("proof-chain-viewer.tsx: proof nodes must use shared Runtime V3 label formatters");
}
for (const relative of [
  "src/components/report-block-reader.tsx",
  "src/components/product-coverage-matrix.tsx",
  "src/features/assets/AssetsPage.tsx",
]) {
  if (!source(relative).includes("runtimeV3CoverageSurfaceLabel(L")) {
    failures.push(`${relative}: coverage surfaces must use the shared bilingual formatter`);
  }
}
const professionalTracking = source("src/features/professional/ProfessionalTaskTracking.tsx");
if (!professionalTracking.includes("runtimeV3PackLabel(L, pack)") || !professionalTracking.includes("runtimeV3TerminalReasonLabel(L")) {
  failures.push("ProfessionalTaskTracking.tsx: pack and terminal reason must use shared Runtime V3 label formatters");
}
const provenance = source("src/components/product-run-provenance.tsx");
if (!provenance.includes("summary.preset_id") || !provenance.includes("runtimeV3PresetLabel(L") || !provenance.includes('L("runtimeV3.run.context")')) {
  failures.push("product-run-provenance.tsx: frozen preset/context provenance is incomplete");
}
const settingsSupport = source("src/features/settings/settings-support.ts");
if (settingsSupport.includes("PRODUCT_PROVIDER_PRESETS") || /\b(?:gpt-5|claude-|gemini-|qwen3|deepseek-v4-pro|sonar-pro)\b/.test(settingsSupport)) {
  failures.push("settings-support.ts: frontend must not keep a second static model list");
}
const modelRouteFields = source("src/features/settings/model-route-fields.tsx");
if (!modelRouteFields.includes("capabilities?.presets") || modelRouteFields.includes("modelOptionsForProvider")) {
  failures.push("model-route-fields.tsx: provider/model choices must come from the model catalog API");
}
const knowledgeLabels = source("src/features/knowledge/knowledge-labels.ts");
for (const name of [
  "knowledgeValueLabel",
  "knowledgeNodeTypeLabel",
  "knowledgeRelationLabel",
  "knowledgeReplicationLaneLabel",
  "knowledgeReplicationStatusLabel",
  "knowledgeNoteLabel",
  "knowledgeValidationLabel",
]) {
  if (!knowledgeLabels.includes(`export function ${name}(`)) {
    failures.push(`knowledge-labels.ts: ${name}() is missing`);
  }
}
for (const relative of [
  "src/features/knowledge/KnowledgeGraphWorkspace.tsx",
  "src/features/knowledge/KnowledgeGraphCandidateReview.tsx",
  "src/features/knowledge/KnowledgeRetrievalWorkspace.tsx",
  "src/features/knowledge/KnowledgeDocumentWorkspace.tsx",
]) {
  if (!source(relative).includes("knowledge-labels")) {
    failures.push(`${relative}: machine values must use the shared knowledge formatter`);
  }
}
for (const [relative, pattern, label] of [
  ["src/features/settings/settings-detail-panels.tsx", /label="Temperature"/, "Temperature"],
  ["src/features/settings/model-route-fields.tsx", /label="API Key"/, "API Key"],
  ["src/features/settings/runtime-data-settings.tsx", /label="SSL mode"/, "SSL mode"],
  ["src/features/settings/runtime-data-settings.tsx", /label="Base URL"/, "Base URL"],
  ["src/features/settings/runtime-data-settings.tsx", />\s*Embedding\s*\/\s*RAG\s*</, "Embedding / RAG"],
  ["src/features/knowledge/KnowledgeRetrievalWorkspace.tsx", /label="(?:MRR|P95|Recall@K|nDCG@K)"/, "knowledge metric label"],
  ["src/features/knowledge/KnowledgeDocumentWorkspace.tsx", /label="Markdown"/, "Markdown field label"],
  ["src/features/knowledge/KnowledgeGraphWorkspace.tsx", /label="ID"/, "graph node ID label"],
]) {
  if (pattern.test(source(relative))) {
    failures.push(`${relative}: untranslated user-facing literal remains (${label})`);
  }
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
