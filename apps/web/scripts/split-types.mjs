import fs from "node:fs";
import path from "node:path";

const sourcePath = path.resolve(process.cwd(), "src", "types.ts");
const targetDirectory = path.resolve(process.cwd(), "src", "types");
const source = fs.readFileSync(sourcePath, "utf8");
const sections = [
  ["system", "export interface HealthStatus"],
  ["framework", "export interface AgentFrameworkComponent"],
  ["tools", "export interface ToolAvailability"],
  ["runtime", "export interface AgentRuntimeContextSection"],
  ["missions", "export interface AgentConversationSummary"],
  ["knowledge-skills", "export interface KnowledgeSource"],
  ["host-reports", "export interface HostRunRecord"],
].map(([name, marker]) => ({ name, marker, index: source.indexOf(marker) }));

if (sections.some((section) => section.index < 0)) {
  throw new Error("types.ts does not match the expected domain markers");
}

for (let index = 0; index < sections.length; index += 1) {
  const section = sections[index];
  section.body = source.slice(section.index, sections[index + 1]?.index ?? source.length).trimStart();
  section.declarations = new Set(
    [...section.body.matchAll(/^export\s+(?:interface|type|class|enum|const)\s+([A-Za-z0-9_]+)/gm)].map((match) => match[1]),
  );
}

fs.mkdirSync(targetDirectory, { recursive: true });
for (const section of sections) {
  const imports = [];
  for (const owner of sections) {
    if (owner === section) continue;
    const used = [...owner.declarations].filter((name) => new RegExp(`\\b${name}\\b`).test(section.body)).sort();
    if (used.length) imports.push(`import type { ${used.join(", ")} } from "./${owner.name}";`);
  }
  const header = [
    `/** ${section.name} API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */`,
    ...imports,
    imports.length ? "" : null,
  ].filter((line) => line !== null).join("\n");
  fs.writeFileSync(path.join(targetDirectory, `${section.name}.ts`), `${header}${section.body}\n`, "utf8");
}

fs.writeFileSync(
  sourcePath,
  [
    "/** Public Web API contract barrel. Domain contracts live in src/types/. */",
    ...sections.map((section) => `export * from "./types/${section.name}";`),
    "",
  ].join("\n"),
  "utf8",
);
