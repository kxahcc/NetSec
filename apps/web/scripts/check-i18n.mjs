import fs from "node:fs";
import path from "node:path";

const srcRoot = path.resolve(process.cwd(), "src");
const i18nPath = path.join(srcRoot, "i18n.tsx");
const localesRoot = path.join(srcRoot, "locales");

const i18nSource = fs.readFileSync(i18nPath, "utf8");
const localeFiles = [...walk(localesRoot)].filter((file) => /\.ts$/.test(file));
const localeSources = new Map(localeFiles.map((file) => [file, fs.readFileSync(file, "utf8")]));
const availableKeys = new Set([
  ...dictionaryKeys(i18nSource),
  ...[...localeSources.values()].flatMap(dictionaryKeys),
]);
const failures = [];

for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file) || localeSources.has(file)) continue;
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

for (const [label, source] of [
  ["i18n.tsx", i18nSource],
  ...[...localeSources.entries()].map(([file, source]) => [path.relative(srcRoot, file), source]),
]) {
  if (/\uFFFD|锟斤拷|Ã[\u0080-\u00bf]|Â[\u0080-\u00bf]/u.test(source)) {
    failures.push(`${label}: possible mojibake marker detected`);
  }
}

for (const [file, source] of localeSources) {
  const dictionaries = exportedDictionaries(source);
  const prefixes = new Set([...dictionaries.keys()].map((name) => name.replace(/_(?:ZH|EN)$/, "")));
  const label = path.relative(srcRoot, file);
  for (const prefix of prefixes) {
    const zh = dictionaries.get(`${prefix}_ZH`) || new Set();
    const en = dictionaries.get(`${prefix}_EN`) || new Set();
    for (const key of zh) {
      if (!en.has(key)) failures.push(`${label}: English value missing for ${key}`);
    }
    for (const key of en) {
      if (!zh.has(key)) failures.push(`${label}: Chinese value missing for ${key}`);
    }
  }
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

function exportedDictionaries(source) {
  const names = [...source.matchAll(/export const ([A-Z0-9_]+_(?:ZH|EN))[^=]*= \{/g)].map((match) => match[1]);
  return new Map(names.map((name) => [name, dictionaryBlock(source, name)]));
}

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
