/**
 * Conversation copy contract.
 *
 * Guards the "会话交互展示" maturity rules:
 *  1. every event type the conversation timeline renders must have an explicit
 *     human label (no raw `event_type` as the turn title);
 *  2. the label resolver must degrade unknown types to a generic label instead
 *     of echoing the raw id;
 *  3. user-facing copy helpers must keep masked-id / de-JSON helpers present.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const repoRoot = path.resolve(webRoot, "..", "..");
const labelsPath = path.join(webRoot, "src", "components", "agent-conversation-labels.ts");
const turnsPath = path.join(webRoot, "src", "components", "agent-conversation-turns.tsx");

const failures = [];

const labelsSource = fs.readFileSync(labelsPath, "utf8");
const turnsSource = fs.readFileSync(turnsPath, "utf8");

const labelKeys = new Set(
  [...labelsSource.matchAll(/^\s*"([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)"\s*:/gm)].map((m) => m[1]),
);

const resolver = labelsSource.match(/export function eventTypeLabel[\s\S]*?\n\}/);
if (!resolver) {
  failures.push("agent-conversation-labels.ts: eventTypeLabel() not found");
} else {
  if (!/L\("conv\.event\.unknown"\)/.test(resolver[0])) {
    failures.push("eventTypeLabel() must fall back to conv.event.unknown instead of the raw event_type");
  }
  if (/return\s+labels\[[^\]]+\]\s*\|\|\s*cleanText\(/.test(resolver[0])) {
    failures.push("eventTypeLabel() still echoes the raw event_type (cleanText fallback)");
  }
}

const whitelistBlock = turnsSource.match(/export function isOperationalConversationEvent[\s\S]*?\.has\(eventType \|\| ""\)/);
if (!whitelistBlock) {
  failures.push("agent-conversation-turns.tsx: isOperationalConversationEvent() not found");
} else {
  const whitelisted = [...new Set([...whitelistBlock[0].matchAll(/"([a-z0-9_.]+)"/g)].map((m) => m[1]))];
  const missing = whitelisted.filter((type) => !labelKeys.has(type));
  for (const type of missing) failures.push(`timeline event type without a human label: ${type}`);
  console.log(`conversation timeline: ${whitelisted.length} rendered event types, ${missing.length} missing labels`);
}

// User-facing body sanitising must exist and stay wired into the turn builder.
// Every repair verb the conversation can label needs copy in both languages.  The label is
// built by interpolation (`conv.repairVerb.${verb}`), so a missing key is not caught by the
// i18n scan -- it renders as the key itself (measured 2026-09-19: `conv.repairVerb.action：…`
// reached the screen).
const generatedPath = path.join(webRoot, "src", "locales", "generated.ts");
const generatedSource = fs.readFileSync(generatedPath, "utf8");
const partsSource = fs.readFileSync(
  path.join(webRoot, "src", "components", "agent-conversation-parts.tsx"),
  "utf8",
);
const repairVerbs = [
  ...new Set(
    [...(partsSource.match(/const REPAIR_VERBS[\s\S]*?\n\};/)?.[0] || "").matchAll(/^\s{2}([a-z_]+):/gm)].map(
      (match) => match[1],
    ),
  ),
];
if (!repairVerbs.length) failures.push("agent-conversation-parts.tsx: no repair verbs found; this check would pass vacuously");
for (const verb of repairVerbs) {
  const occurrences = generatedSource.split(`"conv.repairVerb.${verb}"`).length - 1;
  if (occurrences < 2) {
    failures.push(`generated.ts: conv.repairVerb.${verb} needs copy in both locales (found ${occurrences})`);
  }
}

if (!/function sanitizeConversationText/.test(turnsSource)) {
  failures.push("agent-conversation-turns.tsx: sanitizeConversationText() missing");
}
if (!/return finalizeConversationTurns\(turns\)/.test(turnsSource)) {
  failures.push("agent-conversation-turns.tsx: turns are not finalised (dedupe + sanitise)");
}

const backendEventTypes = collectBackendEventTypes(repoRoot);
const unmapped = [...backendEventTypes].filter((type) => !labelKeys.has(type)).sort();
console.log(
  `backend event types: ${backendEventTypes.size}; with an explicit conversation label: ${backendEventTypes.size - unmapped.length}; falling back to the generic step label: ${unmapped.length}`,
);

if (failures.length) {
  console.error(`conversation copy check failed (${failures.length})`);
  for (const failure of failures.slice(0, 60)) console.error(`- ${failure}`);
  process.exit(1);
}
console.log("conversation copy check passed: timeline labels complete, raw event_type never rendered.");

function collectBackendEventTypes(root) {
  const types = new Set();
  const namespaces =
    "agent_runtime|agent_framework|agent_action|host_run|host_runs|action_request|report|stage1|knowledge|skill|assets|web_surface|targets|handoffs|mission|conversation|graph_run|operator_intake|engagement";
  const pattern = new RegExp(`"((?:${namespaces})\\.[a-z0-9_.]+)"`, "g");
  for (const dir of ["services", "agent", "packages"]) {
    const absolute = path.join(root, dir);
    if (!fs.existsSync(absolute)) continue;
    for (const file of walk(absolute)) {
      if (!file.endsWith(".py")) continue;
      const source = fs.readFileSync(file, "utf8");
      for (const match of source.matchAll(pattern)) {
        const value = match[1];
        if (/(\.md|\.json)$/.test(value) || value.endsWith("_")) continue;
        types.add(value);
      }
    }
  }
  return types;
}

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "node_modules" || entry.name === "__pycache__") continue;
      yield* walk(file);
    } else yield file;
  }
}
