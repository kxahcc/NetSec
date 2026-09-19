/**
 * Page- and feature-name glossary.
 *
 * The console already has a name for every page, and new copy has to reuse it -- a second
 * name for the same page reads as a second page.  Measured need: a settings line shipped
 * saying 「会话驾驶舱」 for the page the rest of the console calls 「Agent 对话」 (fixed in
 * `e15e8ba7`); the same run of copy work also produced 「深测工作台」/「探测工作台」 where the
 * page is called 「深测看板」.
 *
 * The rule is mechanical, and it is the same layer as `check:user-copy` / `check:i18n`:
 *
 * 1. the canonical name of each concept must still be the one in the locale -- if the page
 *    is renamed, this table is updated with it, not left behind; and
 * 2. the *other* names we have actually shipped for those concepts must not reappear in the
 *    zh dictionaries.
 *
 * A synonym that is a legitimate word in another sense (`工作台` for the deep-test *bench*,
 * `控制台` for the operator console as a whole) is deliberately not banned: this list holds
 * the names that were a wrong name for a page, not every word that could describe one.
 */
import fs from "node:fs";
import path from "node:path";

const webRoot = process.cwd();
const labelsPath = path.join(webRoot, "src", "i18n.tsx");
const generatedPath = path.join(webRoot, "src", "locales", "generated.ts");

/** concept -> the locale key that owns its name, plus the wrong names to refuse. */
export const PAGE_GLOSSARY = [
  { key: "nav.cockpit", bannedZh: ["驾驶舱", "会话驾驶舱"] },
  { key: "nav.scope", bannedZh: ["授权页"] },
  { key: "nav.assets", bannedZh: ["攻击面页"] },
  { key: "nav.deeptest", bannedZh: ["探测看板"] },
  { key: "nav.host", bannedZh: ["主机探测"] },
  { key: "nav.runtime", bannedZh: ["任务页"] },
  { key: "nav.reports", bannedZh: ["报告页"] },
  { key: "nav.settings", bannedZh: ["配置页"] },
];

// Line endings are not a fact about this contract (see check-settings-actions.mjs).
const labels = fs.readFileSync(labelsPath, "utf8").replace(/\r\n/g, "\n");
const generated = fs.readFileSync(generatedPath, "utf8").replace(/\r\n/g, "\n");

function localeBlocks() {
  const start = labels.indexOf('const DICTIONARY: Record<Locale, Record<string, string>> = {');
  const zhStart = labels.indexOf('"zh-CN"', start);
  const enStart = labels.indexOf('"en-US"', zhStart);
  if (start < 0 || zhStart < 0 || enStart < 0) return { zh: "", en: "" };
  // The en block ends where the dictionary does: at the next top-level `};` after it.
  const enEnd = labels.indexOf("\n};", enStart);
  return {
    zh: labels.slice(zhStart, enStart),
    en: labels.slice(enStart, enEnd < 0 ? labels.length : enEnd),
  };
}

const { zh, en } = localeBlocks();
if (!zh || !en) {
  console.error("page-glossary contract FAILED: could not read the dictionaries");
  process.exit(1);
}

const failures = [];
const zhAll = zh + "\n" + generated;

function zhValue(key) {
  const match = zh.match(new RegExp(`"${key}":\\s*"([^"]+)"`));
  return match ? match[1] : "";
}

for (const entry of PAGE_GLOSSARY) {
  const canonical = zhValue(entry.key);
  if (!canonical) {
    failures.push(`${entry.key}: the page has no zh name in the dictionary`);
    continue;
  }
  for (const banned of entry.bannedZh) {
    if (!banned) continue;
    if (banned !== canonical && zhAll.includes(banned)) {
      failures.push(
        `"${banned}" is another name for ${entry.key} (the page is called 「${canonical}」)`,
      );
    }
  }
}

if (failures.length) {
  console.error("page-glossary contract FAILED:");
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

const bannedCount = PAGE_GLOSSARY.reduce((total, entry) => total + entry.bannedZh.length, 0);
console.log(
  `page-glossary contract: ok (${PAGE_GLOSSARY.length} concepts, ${bannedCount} refused synonym(s))`,
);
