// A project has one state, and one place computes it.
//
// The bug this guards against: the project badge was derived from host-run counters, so a
// project with a single cancelled host run read "cancelled" while its own button still
// offered to cancel the project. Two sources answered the same question differently, and
// the operator could not tell which one to believe.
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
  if (/cancelled_host_run_count/.test(source)) {
    failures.push(
      `${relative}: derives project state from a host run counter; a host run is one conversation's fact, not the project's state`,
    );
  }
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
