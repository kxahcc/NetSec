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

const cjkPattern = /[\u4e00-\u9fff]/u;
for (const [file, source] of localeSources) {
  const label = path.relative(srcRoot, file);
  for (const match of source.matchAll(/export const ([A-Z0-9_]+_EN)[^=]*= \{/g)) {
    for (const [key, value] of dictionaryEntries(source, match[1])) {
      if (cjkPattern.test(value)) {
        failures.push(`${label}: English value contains Chinese for ${key}`);
      }
    }
  }
}

/**
 * Retired V2 product vocabulary must not survive in shipped locale sources.
 * These are exact historical terms from removed cockpit/worker/engagement
 * surfaces; technical identifiers such as model or provider names are outside
 * this list and are not matched by broad "v2" substrings.
 */
const RETIRED_PRODUCT_COPY = [
  "runtimeV3.cockpit.",
  "backToAgentCockpit",
  "noEngagement",
  "engagementIdOptional",
  "Agent Worker",
  "Worker 池",
  "worker_pool_role",
];
for (const [label, source] of [
  ["i18n.tsx", i18nSource],
  ...[...localeSources.entries()].map(([file, source]) => [path.relative(srcRoot, file), source]),
]) {
  for (const retired of RETIRED_PRODUCT_COPY) {
    if (source.includes(retired)) {
      failures.push(`${label}: retired V2 product copy remains ("${retired}")`);
    }
  }
}

/**
 * The generated catalogue is a migration archive, not a place to keep every
 * string ever shipped.  Only keys still referenced by application code, shared
 * inline overrides, or the two explicitly dynamic skill-kind prefixes may stay.
 */
const generatedPath = path.join(localesRoot, "generated.ts");
const generatedSource = localeSources.get(generatedPath) || "";
const generatedZh = dictionaryBlock(generatedSource, "GENERATED_ZH");
const inlineKeys = new Set(dictionaryKeys(i18nSource));
const applicationSources = [];
for (const file of walk(srcRoot)) {
  if (!/\.(ts|tsx)$/.test(file) || file === i18nPath || localeSources.has(file)) continue;
  applicationSources.push(fs.readFileSync(file, "utf8"));
}
const dynamicGeneratedPrefixes = ["skills.kind.", "skills.resource.kind."];
for (const key of generatedZh) {
  const referenced = inlineKeys.has(key)
    || dynamicGeneratedPrefixes.some((prefix) => key.startsWith(prefix))
    || applicationSources.some((source) => source.includes(`"${key}"`) || source.includes(`'${key}'`));
  if (!referenced) {
    failures.push(`generated.ts: unused key ${key} (remove it or add an explicit dynamic-prefix rule)`);
  }
}

/**
 * One key, one text.
 *
 * The console holds the copy in two places: the generated catalogue and the inline
 * dictionary, which is spread *after* the catalogue and therefore wins silently.  Twelve keys
 * had drifted apart, and the drift is invisible from both sides -- editing the catalogue copy
 * changes nothing on screen, and reading the catalogue tells you the wrong sentence.  One of
 * the twelve had a live consequence: `generated.loadedSkills` is used with a `{value1}`
 * placeholder in the inline table and as a bare label in `app-support.ts`, so the handoff
 * summary the operator reads said "已加载技能 {value1}: ...".
 */
function inlineDictionaryBlock(source, name, nextName) {
  const start = source.indexOf(`"${name}": {`);
  if (start < 0) return "";
  const end = nextName ? source.indexOf(`"${nextName}": {`, start) : -1;
  return source.slice(start, end < 0 ? source.length : end);
}

function literalEntries(block) {
  const entries = new Map();
  for (const match of block.matchAll(/^\s*"([^"]+)"\s*:\s*"((?:\\.|[^"\\])*)"/gm)) {
    entries.set(match[1], match[2]);
  }
  return entries;
}

const inlineZh = literalEntries(inlineDictionaryBlock(i18nSource, "zh-CN", "en-US"));
const inlineEn = literalEntries(inlineDictionaryBlock(i18nSource, "en-US", null));
for (const [key, value] of inlineEn) {
  if (cjkPattern.test(JSON.parse(`"${value}"`))) {
    failures.push(`i18n.tsx: English value contains Chinese for ${key}`);
  }
}
/** The catalogues the inline dictionary overrides, read as the two locale blocks they are. */
function generatedBlocks() {
  const file = path.join(localesRoot, "generated.ts");
  const source = localeSources.get(file);
  if (!source) return { zh: new Map(), en: new Map() };
  const zhStart = source.indexOf("export const GENERATED_ZH");
  const enStart = source.indexOf("export const GENERATED_EN");
  return {
    zh: literalEntries(source.slice(zhStart, enStart)),
    en: literalEntries(source.slice(enStart)),
  };
}

const generated = generatedBlocks();
let compared = 0;
for (const [label, inline, catalogue] of [
  ["zh", inlineZh, generated.zh],
  ["en", inlineEn, generated.en],
]) {
  for (const [key, value] of inline) {
    if (!catalogue.has(key)) continue;
    compared += 1;
    const catalogued = catalogue.get(key);
    if (JSON.parse(`"${value}"`) !== JSON.parse(`"${catalogued}"`)) {
      failures.push(
        `${key} (${label}): the inline dictionary says "${value}" and the generated catalogue says "${catalogued}"`,
      );
    }
  }
}
if (compared < 8) {
  failures.push(`compared only ${compared} shared key(s); this check would pass vacuously`);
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

function dictionaryEntries(source, name) {
  const block = source.match(new RegExp(`export const ${name}[^=]*= \\{([\\s\\S]*?)\\n\\};`))?.[1] || "";
  const entries = new Map();
  for (const match of block.matchAll(/^\s*"((?:\\.|[^"\\])+)"\s*:\s*"((?:\\.|[^"\\])*)"/gm)) {
    entries.set(JSON.parse(`"${match[1]}"`), JSON.parse(`"${match[2]}"`));
  }
  return entries;
}

function* walk(root) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) yield* walk(file);
    else yield file;
  }
}
