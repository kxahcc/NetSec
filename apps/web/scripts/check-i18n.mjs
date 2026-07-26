import fs from "node:fs";
import path from "node:path";

const srcRoot = path.resolve(process.cwd(), "src");
const i18nPath = path.join(srcRoot, "i18n.tsx");
const generatedPath = path.join(srcRoot, "locales", "generated.ts");

const i18nSource = fs.readFileSync(i18nPath, "utf8");
const generatedSource = fs.readFileSync(generatedPath, "utf8");
const availableKeys = new Set([
  ...dictionaryKeys(i18nSource),
  ...dictionaryKeys(generatedSource),
]);
const failures = [];

for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file) || file === generatedPath) continue;
  const source = fs.readFileSync(file, "utf8");
  const relative = path.relative(process.cwd(), file);
  if (/\bL\(\s*"(?:\\.|[^"\\])*"\s*,\s*"/.test(source)) {
    failures.push(`${relative}: legacy L(\"中文\", \"English\") call remains`);
  }
  for (const match of source.matchAll(/\bL\(\s*"((?:\\.|[^"\\])*)"/g)) {
    const key = JSON.parse(`"${match[1]}"`);
    if (!availableKeys.has(key)) failures.push(`${relative}: missing locale key ${key}`);
  }
}

for (const [label, source] of [["i18n.tsx", i18nSource], ["locales/generated.ts", generatedSource]]) {
  if (/\uFFFD|锟斤拷|Ã[\u0080-\u00bf]|Â[\u0080-\u00bf]/u.test(source)) {
    failures.push(`${label}: possible mojibake marker detected`);
  }
}

const generatedZh = dictionaryBlock(generatedSource, "GENERATED_ZH");
const generatedEn = dictionaryBlock(generatedSource, "GENERATED_EN");
for (const key of generatedZh) {
  if (!generatedEn.has(key)) failures.push(`locales/generated.ts: English value missing for ${key}`);
}
for (const key of generatedEn) {
  if (!generatedZh.has(key)) failures.push(`locales/generated.ts: Chinese value missing for ${key}`);
}

if (failures.length) {
  console.error(`i18n contract check failed (${failures.length})`);
  for (const failure of failures.slice(0, 100)) console.error(`- ${failure}`);
  process.exit(1);
}

console.log(`i18n contract check passed: ${availableKeys.size} locale keys; no dual-string calls or mojibake markers.`);

function dictionaryKeys(source) {
  return [...source.matchAll(/^\s*"((?:\\.|[^"\\])+)"\s*:/gm)].map((match) => JSON.parse(`"${match[1]}"`));
}

function dictionaryBlock(source, name) {
  const block = source.match(new RegExp(`export const ${name}[^=]*= \\{([\\s\\S]*?)\\n\\};`))?.[1] || "";
  return new Set(dictionaryKeys(block));
}

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
